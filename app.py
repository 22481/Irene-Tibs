"""MUNA MASAKA Premium Grocery Shopping - Flask commerce application."""
from flask import Flask, render_template, request, redirect, url_for, session, flash, abort, Response
from werkzeug.security import generate_password_hash, check_password_hash
from pathlib import Path
from functools import wraps
import sqlite3
import csv
import io
import os
import secrets
import hmac
from datetime import date

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "database" / "store.db"
app = Flask(__name__)
app.secret_key = os.environ.get("MUNA_MASAKA_SECRET_KEY", "local-development-only-change-this-secret")
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("MUNA_COOKIE_SECURE", "0") == "1",
    PERMANENT_SESSION_LIFETIME=60 * 60 * 8,
    MAX_CONTENT_LENGTH=5 * 1024 * 1024,
)

@app.before_request
def protect_state_changes():
    if request.method == "POST":
        supplied = request.form.get("csrf_token", "")
        expected = session.get("csrf_token", "")
        if not supplied or not expected or not hmac.compare_digest(supplied, expected):
            abort(400, description="Your form session expired. Please go back, refresh and try again.")

@app.after_request
def add_security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    if request.path.startswith("/admin") or request.path.startswith("/account"):
        response.headers.setdefault("Cache-Control", "no-store")
    return response

@app.context_processor
def inject_csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return {"csrf_token": session["csrf_token"]}


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db():
    (BASE_DIR / "database").mkdir(exist_ok=True)
    with get_db() as db:
        db.execute("""CREATE TABLE IF NOT EXISTS products (
            id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
            category TEXT NOT NULL, description TEXT NOT NULL, price INTEGER NOT NULL,
            unit TEXT NOT NULL, image TEXT NOT NULL, featured INTEGER DEFAULT 0,
            active INTEGER DEFAULT 1)""")
        db.execute("""CREATE TABLE IF NOT EXISTS customers (
            id INTEGER PRIMARY KEY AUTOINCREMENT, full_name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL, phone TEXT NOT NULL,
            password_hash TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP)""")
        db.execute("""CREATE TABLE IF NOT EXISTS orders (
            id INTEGER PRIMARY KEY AUTOINCREMENT, customer_id INTEGER NOT NULL,
            customer_name TEXT NOT NULL, phone TEXT NOT NULL, email TEXT,
            fulfilment TEXT NOT NULL, address TEXT, payment_method TEXT NOT NULL,
            subtotal INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'Awaiting payment',
            payment_status TEXT NOT NULL DEFAULT 'Pending', created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(customer_id) REFERENCES customers(id))""")
        db.execute("""CREATE TABLE IF NOT EXISTS order_items (
            id INTEGER PRIMARY KEY AUTOINCREMENT, order_id INTEGER NOT NULL,
            product_id INTEGER, product_name TEXT NOT NULL, unit TEXT NOT NULL,
            unit_price INTEGER NOT NULL, quantity INTEGER NOT NULL, line_total INTEGER NOT NULL,
            FOREIGN KEY(order_id) REFERENCES orders(id) ON DELETE CASCADE)""")
        db.execute("""CREATE TABLE IF NOT EXISTS transactions (
            id INTEGER PRIMARY KEY AUTOINCREMENT, order_id INTEGER NOT NULL,
            payment_method TEXT NOT NULL, amount INTEGER NOT NULL,
            reference TEXT UNIQUE NOT NULL, status TEXT NOT NULL DEFAULT 'Pending',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(order_id) REFERENCES orders(id) ON DELETE CASCADE)""")
        # Safe additive migrations for databases created by earlier project versions.
        product_columns = {row[1] for row in db.execute("PRAGMA table_info(products)").fetchall()}
        if "stock_quantity" not in product_columns:
            db.execute("ALTER TABLE products ADD COLUMN stock_quantity INTEGER NOT NULL DEFAULT 50")
        if "low_stock_threshold" not in product_columns:
            db.execute("ALTER TABLE products ADD COLUMN low_stock_threshold INTEGER NOT NULL DEFAULT 5")
        if "sku" not in product_columns:
            db.execute("ALTER TABLE products ADD COLUMN sku TEXT")
        db.execute("""CREATE TABLE IF NOT EXISTS staff_users (
            id INTEGER PRIMARY KEY AUTOINCREMENT, full_name TEXT NOT NULL,
            username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'staff', active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP)""")
        db.execute("""CREATE TABLE IF NOT EXISTS admin_activity (
            id INTEGER PRIMARY KEY AUTOINCREMENT, staff_id INTEGER,
            action TEXT NOT NULL, details TEXT NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(staff_id) REFERENCES staff_users(id))""")
        db.execute("""CREATE TABLE IF NOT EXISTS suppliers (
            id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
            contact_person TEXT, phone TEXT, email TEXT, location TEXT,
            notes TEXT, active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP)""")
        db.execute("""CREATE TABLE IF NOT EXISTS inventory_batches (
            id INTEGER PRIMARY KEY AUTOINCREMENT, product_id INTEGER NOT NULL,
            supplier_id INTEGER, batch_code TEXT NOT NULL, quantity_received INTEGER NOT NULL,
            quantity_remaining INTEGER NOT NULL, received_date TEXT NOT NULL,
            expiry_date TEXT, cost_per_unit INTEGER NOT NULL DEFAULT 0,
            notes TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(product_id) REFERENCES products(id),
            FOREIGN KEY(supplier_id) REFERENCES suppliers(id))""")
        db.execute("""CREATE TABLE IF NOT EXISTS support_tickets (
            id INTEGER PRIMARY KEY AUTOINCREMENT, customer_id INTEGER,
            customer_name TEXT NOT NULL, email TEXT, phone TEXT,
            subject TEXT NOT NULL, message TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'Open',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(customer_id) REFERENCES customers(id))""")
        db.execute("""CREATE TABLE IF NOT EXISTS order_item_batches (
            id INTEGER PRIMARY KEY AUTOINCREMENT, order_item_id INTEGER NOT NULL,
            batch_id INTEGER NOT NULL, quantity INTEGER NOT NULL,
            FOREIGN KEY(order_item_id) REFERENCES order_items(id) ON DELETE CASCADE,
            FOREIGN KEY(batch_id) REFERENCES inventory_batches(id))""")
        db.execute("CREATE INDEX IF NOT EXISTS idx_batches_expiry ON inventory_batches(expiry_date)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_tickets_status ON support_tickets(status)")
        db.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_products_name ON products(name)")
        products = [
                ("Matoke (Green Cooking Bananas)", "Fresh Produce", "Fresh green matoke selected for steaming, mashing and traditional family meals.", 5000, "bunch", "https://images.unsplash.com/photo-1571771894821-ce9b6c11b08e?w=900", 1),
                ("Fresh Grasshoppers (Nsenene)", "Local Delicacies", "A seasonal Ugandan delicacy. Select your preferred pack size and confirm availability before ordering.", 18000, "500 g pack", "https://images.unsplash.com/photo-1547592180-85f173990554?w=900", 1),
                ("Fresh Tomatoes", "Fresh Produce", "Fresh tomatoes for sauces, salads and home cooking.", 5000, "1 kg", "https://images.unsplash.com/photo-1546094096-0df4bcaaa337?w=900", 1),
                ("Fresh Avocados", "Fresh Produce", "Carefully selected ripe avocados, ideal for salads and everyday meals.", 2500, "each", "https://images.unsplash.com/photo-1523049673857-eb18f1d7b578?w=900", 1),
                ("Fresh Leafy Greens", "Fresh Produce", "A selection of fresh leafy greens for nutritious home cooking.", 3000, "bunch", "https://images.unsplash.com/photo-1540420773420-3366772f4999?w=900", 1),
                ("Sweet Pineapples", "Fresh Produce", "Juicy whole pineapples selected for freshness.", 6000, "each", "https://images.unsplash.com/photo-1550258987-190a2d41a8ba?w=900", 1),
                ("Red Apples", "Fresh Produce", "Crisp, naturally sweet apples selected for freshness and quality.", 6000, "pack of 4", "https://images.unsplash.com/photo-1560806887-1e4cd0b6cbd6?w=900", 0),
                ("Farm Fresh Eggs", "Dairy & Eggs", "Everyday farm-fresh eggs, packed with care.", 14000, "tray of 30", "https://images.unsplash.com/photo-1506976785307-8732e854ad03?w=900", 0),
                ("Long Grain Rice", "Pantry Essentials", "Quality long-grain rice for family meals and special occasions.", 8500, "2 kg", "https://images.unsplash.com/photo-1586201375761-83865001e31c?w=900", 0),
                ("Fresh Beans", "Fresh Produce", "Quality beans for nutritious everyday meals.", 7000, "1 kg", "https://images.unsplash.com/photo-1490645935967-10de6ba17061?w=900", 0),
                ("Whole Milk", "Dairy & Eggs", "A daily dairy essential. Check packaging for storage instructions.", 4500, "1 litre", "https://images.unsplash.com/photo-1563636619-e9143da7973b?w=900", 0),
                ("Cooking Oil", "Pantry Essentials", "Versatile cooking oil for everyday kitchen use.", 12000, "1 litre", "https://images.unsplash.com/photo-1474979266404-7eaacbcd87c5?w=900", 0),
        ]
        db.executemany("INSERT OR IGNORE INTO products (name,category,description,price,unit,image,featured) VALUES (?,?,?,?,?,?,?)", products)



def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("staff_id"):
            flash("Please sign in with your staff account to access the management area.", "info")
            return redirect(url_for("admin_login", next=request.path))
        return view(*args, **kwargs)
    return wrapped


def roles_required(*roles):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if not session.get("staff_id"):
                flash("Please sign in with your staff account.", "info")
                return redirect(url_for("admin_login", next=request.path))
            if session.get("staff_role") not in roles:
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator

def log_admin_action(action, details):
    if session.get("staff_id"):
        with get_db() as db:
            db.execute("INSERT INTO admin_activity (staff_id,action,details) VALUES (?,?,?)",
                       (session["staff_id"], action, details[:500]))


def cart_details():
    cart = session.get("cart", {})
    if not cart:
        return [], 0
    ids = [int(i) for i in cart.keys()]
    marks = ",".join("?" for _ in ids)
    with get_db() as db:
        products = db.execute(f"SELECT * FROM products WHERE id IN ({marks}) AND active=1", ids).fetchall()
    items, total = [], 0
    for product in products:
        qty = max(1, min(99, int(cart.get(str(product["id"]), 1))))
        line_total = product["price"] * qty
        items.append({"product": product, "quantity": qty, "line_total": line_total})
        total += line_total
    return items, total


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("customer_id"):
            flash("Please register or sign in before continuing to checkout.", "info")
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapped


@app.context_processor
def inject_shared_data():
    return {
        "cart_count": sum(int(q) for q in session.get("cart", {}).values()),
        "current_customer": session.get("customer_name"),
        "current_staff": session.get("staff_name"),
        "staff_role": session.get("staff_role")
    }


@app.route("/")
def home():
    with get_db() as db:
        featured = db.execute("SELECT * FROM products WHERE active=1 AND featured=1 ORDER BY id LIMIT 8").fetchall()
        categories = db.execute("SELECT DISTINCT category FROM products WHERE active=1 ORDER BY category").fetchall()
    return render_template("home.html", featured=featured, categories=categories)


@app.route("/shop")
def shop():
    category, search = request.args.get("category", "").strip(), request.args.get("q", "").strip()
    query, params = "SELECT * FROM products WHERE active=1", []
    if category:
        query += " AND category=?"; params.append(category)
    if search:
        query += " AND (name LIKE ? OR description LIKE ?)"; params.extend([f"%{search}%", f"%{search}%"])
    query += " ORDER BY featured DESC, name"
    with get_db() as db:
        products = db.execute(query, params).fetchall()
        categories = db.execute("SELECT DISTINCT category FROM products WHERE active=1 ORDER BY category").fetchall()
    return render_template("shop.html", products=products, categories=categories, selected_category=category, search=search)


@app.route("/product/<int:product_id>")
def product_detail(product_id):
    with get_db() as db:
        product = db.execute("SELECT * FROM products WHERE id=? AND active=1", (product_id,)).fetchone()
    if not product:
        flash("That product could not be found.", "warning"); return redirect(url_for("shop"))
    return render_template("product.html", product=product)


@app.post("/cart/add/<int:product_id>")
def add_to_cart(product_id):
    with get_db() as db:
        product = db.execute("SELECT id,stock_quantity FROM products WHERE id=? AND active=1", (product_id,)).fetchone()
    if not product:
        flash("This product is currently unavailable.", "warning"); return redirect(url_for("shop"))
    try: quantity = max(1, min(99, int(request.form.get("quantity", 1))))
    except (TypeError, ValueError): quantity = 1
    cart = session.get("cart", {}); key = str(product_id)
    available = int(product["stock_quantity"] or 0)
    if available <= 0:
        flash("This item is currently out of stock.", "warning"); return redirect(request.referrer or url_for("shop"))
    cart[key] = min(available, 99, int(cart.get(key, 0)) + quantity); session["cart"] = cart
    flash("Added to your shopping trolley.", "success")
    return redirect(request.referrer or url_for("shop"))


@app.route("/cart")
def cart():
    items, total = cart_details()
    return render_template("cart.html", items=items, total=total)


@app.post("/cart/update")
def update_cart():
    cart = session.get("cart", {})
    for key in list(cart):
        try: quantity = int(request.form.get(f"quantity_{key}", cart[key]))
        except (TypeError, ValueError): quantity = 1
        if quantity <= 0: cart.pop(key, None)
        else: cart[key] = min(quantity, 99)
    session["cart"] = cart; flash("Your shopping trolley has been updated.", "success")
    return redirect(url_for("cart"))


@app.post("/cart/remove/<int:product_id>")
def remove_from_cart(product_id):
    cart = session.get("cart", {}); cart.pop(str(product_id), None); session["cart"] = cart
    flash("Item removed from your shopping trolley.", "info")
    return redirect(url_for("cart"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip().lower()
        phone = request.form.get("phone", "").strip()
        password = request.form.get("password", "")
        if not name or not email or not phone or len(password) < 10:
            flash("Complete all fields. Your password must have at least 10 characters.", "warning")
            return render_template("auth.html", mode="register")
        try:
            with get_db() as db:
                cur = db.execute("INSERT INTO customers (full_name,email,phone,password_hash) VALUES (?,?,?,?)", (name,email,phone,generate_password_hash(password)))
                customer_id = cur.lastrowid
        except sqlite3.IntegrityError:
            flash("An account with that email already exists. Please sign in.", "warning")
            return redirect(url_for("login"))
        saved_cart = session.get("cart", {})
        session.clear(); session["cart"] = saved_cart
        session["customer_id"], session["customer_name"] = customer_id, name
        flash("Welcome to MUNA MASAKA. Your customer account is ready.", "success")
        return redirect(url_for("cart") if session.get("cart") else url_for("shop"))
    return render_template("auth.html", mode="register")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        with get_db() as db:
            customer = db.execute("SELECT * FROM customers WHERE email=?", (email,)).fetchone()
        if not customer or not check_password_hash(customer["password_hash"], password):
            flash("Email or password is incorrect.", "warning")
            return render_template("auth.html", mode="login")
        saved_cart = session.get("cart", {})
        session.clear(); session["cart"] = saved_cart
        session["customer_id"], session["customer_name"] = customer["id"], customer["full_name"]
        flash(f"Welcome back, {customer['full_name']}.", "success")
        destination = request.form.get("next", "")
        return redirect(destination if destination.startswith("/") and not destination.startswith("//") else url_for("shop"))
    return render_template("auth.html", mode="login", next=request.args.get("next", ""))


@app.post("/logout")
def logout():
    session.pop("customer_id", None); session.pop("customer_name", None)
    flash("You have signed out.", "info")
    return redirect(url_for("home"))


@app.route("/account/orders")
@login_required
def my_orders():
    with get_db() as db:
        orders = db.execute("SELECT * FROM orders WHERE customer_id=? ORDER BY id DESC", (session["customer_id"],)).fetchall()
    return render_template("orders.html", orders=orders)


@app.route("/orders/<int:order_id>")
@login_required
def order_detail(order_id):
    with get_db() as db:
        order = db.execute("SELECT * FROM orders WHERE id=? AND customer_id=?", (order_id, session["customer_id"])).fetchone()
        if not order:
            flash("Order not found.", "warning"); return redirect(url_for("my_orders"))
        items = db.execute("SELECT * FROM order_items WHERE order_id=?", (order_id,)).fetchall()
        transaction = db.execute("SELECT * FROM transactions WHERE order_id=? ORDER BY id DESC LIMIT 1", (order_id,)).fetchone()
    return render_template("order_detail.html", order=order, items=items, transaction=transaction)


@app.route("/checkout", methods=["GET", "POST"])
@login_required
def checkout():
    items, total = cart_details()
    if not items:
        flash("Your shopping trolley is empty.", "warning"); return redirect(url_for("shop"))
    with get_db() as db:
        customer = db.execute("SELECT * FROM customers WHERE id=?", (session["customer_id"],)).fetchone()
    if request.method == "POST":
        name = request.form.get("name", customer["full_name"]).strip()
        phone = request.form.get("phone", customer["phone"]).strip()
        email = request.form.get("email", customer["email"]).strip()
        fulfilment = request.form.get("fulfilment", "Delivery")
        address = request.form.get("address", "").strip()
        payment = request.form.get("payment", "MTN Mobile Money")
        if not name or not phone or fulfilment not in ("Delivery", "Collection") or payment not in ("MTN Mobile Money", "Airtel Money", "Pay on collection") or (fulfilment == "Delivery" and not address):
            flash("Please check your customer and payment details.", "warning")
            return render_template("checkout.html", items=items, total=total, customer=customer)
        with get_db() as db:
            for item in items:
                available = db.execute("SELECT stock_quantity FROM products WHERE id=? AND active=1", (item["product"]["id"],)).fetchone()
                if not available or available["stock_quantity"] < item["quantity"]:
                    flash(f"There is not enough stock for {item['product']['name']}. Please update your trolley.", "warning")
                    return redirect(url_for("cart"))
            cur = db.execute("""INSERT INTO orders (customer_id,customer_name,phone,email,fulfilment,address,payment_method,subtotal,status,payment_status)
                VALUES (?,?,?,?,?,?,?,?, 'Awaiting payment', 'Pending')""", (customer["id"],name,phone,email,fulfilment,address,payment,total))
            order_id = cur.lastrowid
            transaction_reference = f"MM-PAY-{order_id:06d}-{secrets.token_hex(3).upper()}"
            db.execute("INSERT INTO transactions (order_id,payment_method,amount,reference,status) VALUES (?,?,?,?, 'Pending')", (order_id,payment,total,transaction_reference))
            for item in items:
                p = item["product"]
                item_cursor = db.execute("INSERT INTO order_items (order_id,product_id,product_name,unit,unit_price,quantity,line_total) VALUES (?,?,?,?,?,?,?)", (order_id,p["id"],p["name"],p["unit"],p["price"],item["quantity"],item["line_total"]))
                remaining_to_allocate = item["quantity"]
                batches = db.execute("SELECT id,quantity_remaining FROM inventory_batches WHERE product_id=? AND quantity_remaining>0 AND (expiry_date IS NULL OR expiry_date>=date('now')) ORDER BY CASE WHEN expiry_date IS NULL THEN 1 ELSE 0 END, expiry_date, received_date, id", (p["id"],)).fetchall()
                for batch in batches:
                    if remaining_to_allocate <= 0: break
                    allocated = min(remaining_to_allocate, batch["quantity_remaining"])
                    db.execute("UPDATE inventory_batches SET quantity_remaining=quantity_remaining-? WHERE id=?", (allocated,batch["id"]))
                    db.execute("INSERT INTO order_item_batches (order_item_id,batch_id,quantity) VALUES (?,?,?)", (item_cursor.lastrowid,batch["id"],allocated))
                    remaining_to_allocate -= allocated
                db.execute("UPDATE products SET stock_quantity=stock_quantity-? WHERE id=?", (item["quantity"],p["id"]))
        session["cart"] = {}
        # This records a payment initiation request only; no money is collected without a configured gateway.
        flash("Your order has been recorded. Payment is marked pending until the selected provider is connected and confirms it.", "success")
        return redirect(url_for("order_detail", order_id=order_id))
    return render_template("checkout.html", items=items, total=total, customer=customer)


@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")
        with get_db() as db:
            staff = db.execute("SELECT * FROM staff_users WHERE username=? AND active=1", (username,)).fetchone()
        if not staff or not check_password_hash(staff["password_hash"], password):
            flash("Staff username or password is incorrect.", "warning")
            return render_template("admin_login.html")
        session.clear()
        session["staff_id"] = staff["id"]
        session["staff_name"] = staff["full_name"]
        session["staff_role"] = staff["role"]
        destination = request.form.get("next", "")
        return redirect(destination if destination.startswith("/admin") else url_for("admin_dashboard"))
    return render_template("admin_login.html", next=request.args.get("next", ""))


@app.post("/admin/logout")
@admin_required
def admin_logout():
    session.pop("staff_id", None); session.pop("staff_name", None); session.pop("staff_role", None)
    flash("You have signed out of the management area.", "info")
    return redirect(url_for("home"))


@app.route("/admin")
@app.route("/admin/dashboard")
@admin_required
def admin_dashboard():
    with get_db() as db:
        metrics = {
            "products": db.execute("SELECT COUNT(*) FROM products WHERE active=1").fetchone()[0],
            "customers": db.execute("SELECT COUNT(*) FROM customers").fetchone()[0],
            "orders": db.execute("SELECT COUNT(*) FROM orders").fetchone()[0],
            "pending": db.execute("SELECT COUNT(*) FROM orders WHERE payment_status='Pending'").fetchone()[0],
            "paid_sales": db.execute("SELECT COALESCE(SUM(subtotal),0) FROM orders WHERE payment_status='Paid'").fetchone()[0],
            "low_stock": db.execute("SELECT COUNT(*) FROM products WHERE active=1 AND stock_quantity<=low_stock_threshold").fetchone()[0],
            "open_tickets": db.execute("SELECT COUNT(*) FROM support_tickets WHERE status!='Resolved'").fetchone()[0],
            "expiring_batches": db.execute("SELECT COUNT(*) FROM inventory_batches WHERE expiry_date IS NOT NULL AND expiry_date<=date('now','+30 day') AND quantity_remaining>0").fetchone()[0]
        }
        recent_orders = db.execute("SELECT * FROM orders ORDER BY id DESC LIMIT 10").fetchall()
        low_products = db.execute("SELECT * FROM products WHERE active=1 AND stock_quantity<=low_stock_threshold ORDER BY stock_quantity ASC LIMIT 8").fetchall()
    return render_template("admin_dashboard.html", metrics=metrics, recent_orders=recent_orders, low_products=low_products)


@app.route("/admin/products")
@admin_required
def admin_products():
    with get_db() as db:
        products = db.execute("SELECT * FROM products ORDER BY active DESC, name").fetchall()
    return render_template("admin_products.html", products=products)


@app.route("/admin/products/new", methods=["GET", "POST"])
@app.route("/admin/products/<int:product_id>/edit", methods=["GET", "POST"])
@roles_required("admin", "manager")
def admin_product_form(product_id=None):
    with get_db() as db:
        product = db.execute("SELECT * FROM products WHERE id=?", (product_id,)).fetchone() if product_id else None
        if product_id and not product:
            abort(404)
        if request.method == "POST":
            name = request.form.get("name", "").strip()
            category = request.form.get("category", "Fresh Produce").strip()
            description = request.form.get("description", "").strip()
            unit = request.form.get("unit", "each").strip()
            image = request.form.get("image", "").strip()
            try:
                price = int(request.form.get("price", "0")); stock = int(request.form.get("stock_quantity", "0")); threshold = int(request.form.get("low_stock_threshold", "5"))
            except ValueError:
                flash("Price and stock values must be whole numbers.", "warning")
                return render_template("admin_product_form.html", product=product)
            if not name or not category or not description or not unit or price < 0 or stock < 0 or threshold < 0:
                flash("Complete the required fields and use valid non-negative amounts.", "warning")
                return render_template("admin_product_form.html", product=product)
            featured = 1 if request.form.get("featured") == "on" else 0
            active = 1 if request.form.get("active") == "on" else 0
            try:
                if product:
                    db.execute("UPDATE products SET name=?,category=?,description=?,price=?,unit=?,image=?,featured=?,active=?,stock_quantity=?,low_stock_threshold=? WHERE id=?",
                               (name,category,description,price,unit,image,featured,active,stock,threshold,product_id))
                    action = "Updated product"
                else:
                    db.execute("INSERT INTO products (name,category,description,price,unit,image,featured,active,stock_quantity,low_stock_threshold) VALUES (?,?,?,?,?,?,?,?,?,?)",
                               (name,category,description,price,unit,image,featured,active,stock,threshold))
                    action = "Created product"
            except sqlite3.IntegrityError:
                flash("A product with that name already exists.", "warning")
                return render_template("admin_product_form.html", product=product)
            log_admin_action(action, name)
            flash(f"{name} has been saved.", "success")
            return redirect(url_for("admin_products"))
    return render_template("admin_product_form.html", product=product)


@app.post("/admin/products/<int:product_id>/stock")
@roles_required("admin", "manager")
def admin_update_stock(product_id):
    try:
        stock = int(request.form.get("stock_quantity", "-1"))
    except ValueError:
        stock = -1
    if stock < 0:
        flash("Stock must be zero or greater.", "warning")
    else:
        with get_db() as db:
            db.execute("UPDATE products SET stock_quantity=? WHERE id=?", (stock, product_id))
            product = db.execute("SELECT name FROM products WHERE id=?", (product_id,)).fetchone()
        if product:
            log_admin_action("Updated stock", f"{product['name']}: {stock}")
            flash("Stock quantity updated.", "success")
    return redirect(url_for("admin_products"))


@app.route("/admin/orders")
@admin_required
def admin_orders():
    status = request.args.get("status", "").strip()
    query = "SELECT * FROM orders"; params = []
    if status:
        query += " WHERE status=?"; params.append(status)
    query += " ORDER BY id DESC"
    with get_db() as db:
        orders = db.execute(query, params).fetchall()
    return render_template("admin_orders.html", orders=orders, selected_status=status)


@app.route("/admin/orders/<int:order_id>", methods=["GET", "POST"])
@admin_required
def admin_order_detail(order_id):
    with get_db() as db:
        order = db.execute("SELECT * FROM orders WHERE id=?", (order_id,)).fetchone()
        if not order:
            abort(404)
        if request.method == "POST":
            status = request.form.get("status", "")
            payment_status = request.form.get("payment_status", "")
            allowed_status = {"Awaiting payment", "Processing", "Ready for collection", "Out for delivery", "Completed", "Cancelled"}
            allowed_payment = {"Pending", "Paid", "Failed", "Refunded"}
            if status not in allowed_status or payment_status not in allowed_payment:
                flash("Select valid order and payment statuses.", "warning")
            elif payment_status == "Refunded" and order["payment_status"] != "Paid":
                flash("A refund can only be recorded for an order previously marked as paid.", "warning")
            elif session.get("staff_role") == "staff" and payment_status != order["payment_status"]:
                flash("Staff can update fulfilment progress but cannot reconcile payments.", "warning")
            elif order["status"] == "Cancelled" and (status != "Cancelled" or payment_status != order["payment_status"]):
                flash("A cancelled order cannot be reopened or have its payment record changed. Create a new order instead.", "warning")
            elif status == "Cancelled" and order["payment_status"] == "Paid" and payment_status != "Refunded":
                flash("A paid order must be refunded before it can be cancelled.", "warning")
            else:
                # Restore stock once if an uncompleted order is cancelled.
                if status == "Cancelled" and order["status"] != "Cancelled":
                    for line in db.execute("SELECT id,product_id,quantity FROM order_items WHERE order_id=?", (order_id,)).fetchall():
                        if line["product_id"] is not None:
                            db.execute("UPDATE products SET stock_quantity=stock_quantity+? WHERE id=?", (line["quantity"], line["product_id"]))
                        allocations = db.execute("SELECT batch_id,quantity FROM order_item_batches WHERE order_item_id=?", (line["id"],)).fetchall()
                        for allocation in allocations:
                            db.execute("UPDATE inventory_batches SET quantity_remaining=quantity_remaining+? WHERE id=?", (allocation["quantity"],allocation["batch_id"]))
                # Payment status is an audited manual reconciliation until a gateway is connected.
                db.execute("UPDATE orders SET status=?,payment_status=? WHERE id=?", (status,payment_status,order_id))
                db.execute("UPDATE transactions SET status=? WHERE order_id=?", (payment_status,order_id))
                log_admin_action("Updated order", f"Order #{order_id}: {status}; payment {payment_status}")
                flash("Order record updated. Ensure payment status reflects provider-confirmed funds only.", "success")
                order = db.execute("SELECT * FROM orders WHERE id=?", (order_id,)).fetchone()
        items = db.execute("SELECT * FROM order_items WHERE order_id=?", (order_id,)).fetchall()
        transaction = db.execute("SELECT * FROM transactions WHERE order_id=? ORDER BY id DESC LIMIT 1", (order_id,)).fetchone()
    return render_template("admin_order_detail.html", order=order, items=items, transaction=transaction)


@app.route("/admin/customers")
@roles_required("admin", "manager")
def admin_customers():
    with get_db() as db:
        customers = db.execute("SELECT c.id,c.full_name,c.email,c.phone,c.created_at,COUNT(o.id) AS order_count,COALESCE(SUM(CASE WHEN o.payment_status='Paid' THEN o.subtotal ELSE 0 END),0) AS paid_total FROM customers c LEFT JOIN orders o ON o.customer_id=c.id GROUP BY c.id ORDER BY c.id DESC").fetchall()
    return render_template("admin_customers.html", customers=customers)


@app.route("/admin/reports")
@roles_required("admin", "manager")
def admin_reports():
    with get_db() as db:
        daily = db.execute("SELECT date(created_at) AS day,COUNT(*) AS orders,COALESCE(SUM(CASE WHEN payment_status='Paid' THEN subtotal ELSE 0 END),0) AS paid_sales FROM orders GROUP BY date(created_at) ORDER BY day DESC LIMIT 14").fetchall()
        payment_summary = db.execute("SELECT payment_status,COUNT(*) AS count,COALESCE(SUM(subtotal),0) AS value FROM orders GROUP BY payment_status").fetchall()
        bestsellers = db.execute("SELECT product_name,SUM(quantity) AS units,SUM(line_total) AS value FROM order_items GROUP BY product_name ORDER BY units DESC LIMIT 8").fetchall()
    return render_template("admin_reports.html", daily=daily, payment_summary=payment_summary, bestsellers=bestsellers)


@app.route("/admin/reports/orders.csv")
@roles_required("admin", "manager")
def export_orders_csv():
    with get_db() as db:
        rows = db.execute("SELECT o.id,o.created_at,o.customer_name,o.phone,o.email,o.fulfilment,o.address,o.subtotal,o.status,o.payment_method,o.payment_status,t.reference FROM orders o LEFT JOIN transactions t ON t.order_id=o.id ORDER BY o.id DESC").fetchall()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Order ID", "Created at", "Customer", "Phone", "Email", "Fulfilment", "Address", "Subtotal UGX", "Order status", "Payment method", "Payment status", "Transaction reference"])
    writer.writerows([tuple(row) for row in rows])
    return Response(output.getvalue(), mimetype="text/csv", headers={"Content-Disposition": "attachment; filename=muna_masaka_orders.csv"})

@app.route("/admin/activity")
@roles_required("admin", "manager")
def admin_activity():
    with get_db() as db:
        activity = db.execute("SELECT a.*,s.full_name FROM admin_activity a LEFT JOIN staff_users s ON s.id=a.staff_id ORDER BY a.id DESC LIMIT 100").fetchall()
    return render_template("admin_activity.html", activity=activity)


@app.route("/admin/staff", methods=["GET", "POST"])
@roles_required("admin")
def admin_staff():
    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")
        role = request.form.get("role", "staff")
        if not full_name or not username or len(password) < 12 or role not in ("manager", "staff"):
            flash("Enter staff details, choose a valid role and use a password of at least 12 characters.", "warning")
        else:
            try:
                with get_db() as db:
                    db.execute("INSERT INTO staff_users (full_name,username,password_hash,role) VALUES (?,?,?,?)",
                               (full_name, username, generate_password_hash(password), role))
                log_admin_action("Created staff account", username)
                flash("Staff account created.", "success")
                return redirect(url_for("admin_staff"))
            except sqlite3.IntegrityError:
                flash("That staff username is already in use.", "warning")
    with get_db() as db:
        staff = db.execute("SELECT id,full_name,username,role,active,created_at FROM staff_users ORDER BY id DESC").fetchall()
    return render_template("admin_staff.html", staff=staff)

@app.post("/admin/staff/<int:staff_id>/toggle")
@roles_required("admin")
def admin_toggle_staff(staff_id):
    if staff_id == session.get("staff_id"):
        flash("You cannot deactivate your own active account.", "warning")
    else:
        with get_db() as db:
            db.execute("UPDATE staff_users SET active=CASE active WHEN 1 THEN 0 ELSE 1 END WHERE id=?", (staff_id,))
            row = db.execute("SELECT username,active FROM staff_users WHERE id=?", (staff_id,)).fetchone()
        if row:
            log_admin_action("Changed staff access", f"{row['username']}: active={row['active']}")
            flash("Staff access updated.", "success")
    return redirect(url_for("admin_staff"))

@app.route("/admin/suppliers", methods=["GET", "POST"])
@roles_required("admin", "manager")
def admin_suppliers():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        if not name:
            flash("Supplier name is required.", "warning")
        else:
            with get_db() as db:
                db.execute("INSERT INTO suppliers (name,contact_person,phone,email,location,notes) VALUES (?,?,?,?,?,?)",
                           (name, request.form.get("contact_person", "").strip(), request.form.get("phone", "").strip(), request.form.get("email", "").strip(), request.form.get("location", "").strip(), request.form.get("notes", "").strip()))
            log_admin_action("Added supplier", name)
            flash("Supplier saved.", "success")
            return redirect(url_for("admin_suppliers"))
    with get_db() as db:
        suppliers = db.execute("SELECT * FROM suppliers ORDER BY name").fetchall()
    return render_template("admin_suppliers.html", suppliers=suppliers)

@app.route("/admin/batches", methods=["GET", "POST"])
@roles_required("admin", "manager")
def admin_batches():
    if request.method == "POST":
        try:
            product_id = int(request.form.get("product_id", "0")); supplier_id = request.form.get("supplier_id") or None
            quantity = int(request.form.get("quantity", "0")); cost = int(request.form.get("cost_per_unit", "0"))
            received = request.form.get("received_date") or date.today().isoformat(); expiry = request.form.get("expiry_date") or None
            code = request.form.get("batch_code", "").strip()
            if quantity <= 0 or cost < 0 or not code: raise ValueError
        except (TypeError, ValueError):
            flash("Enter a batch code, positive quantity and valid cost.", "warning")
        else:
            with get_db() as db:
                product = db.execute("SELECT id,name FROM products WHERE id=?", (product_id,)).fetchone()
                if not product:
                    flash("Choose a valid product.", "warning")
                else:
                    db.execute("INSERT INTO inventory_batches (product_id,supplier_id,batch_code,quantity_received,quantity_remaining,received_date,expiry_date,cost_per_unit,notes) VALUES (?,?,?,?,?,?,?,?,?)",
                               (product_id,supplier_id,code,quantity,quantity,received,expiry,cost,request.form.get("notes", "").strip()))
                    db.execute("UPDATE products SET stock_quantity=stock_quantity+? WHERE id=?", (quantity, product_id))
                    log_admin_action("Received inventory batch", f"{code}: {product['name']} +{quantity}")
                    flash("Batch recorded and product stock increased.", "success")
                    return redirect(url_for("admin_batches"))
    with get_db() as db:
        products = db.execute("SELECT id,name,unit FROM products WHERE active=1 ORDER BY name").fetchall()
        suppliers = db.execute("SELECT id,name FROM suppliers WHERE active=1 ORDER BY name").fetchall()
        batches = db.execute("SELECT b.*,p.name AS product_name,s.name AS supplier_name FROM inventory_batches b JOIN products p ON p.id=b.product_id LEFT JOIN suppliers s ON s.id=b.supplier_id ORDER BY COALESCE(b.expiry_date,'9999-12-31'),b.id DESC LIMIT 100").fetchall()
    return render_template("admin_batches.html", products=products, suppliers=suppliers, batches=batches, today=date.today().isoformat())

@app.route("/admin/support", methods=["GET", "POST"])
@roles_required("admin", "manager", "staff")
def admin_support():
    if request.method == "POST":
        ticket_id = int(request.form.get("ticket_id", "0")); status = request.form.get("status", "Open")
        if status not in ("Open", "In progress", "Resolved"):
            abort(400)
        with get_db() as db:
            db.execute("UPDATE support_tickets SET status=? WHERE id=?", (status, ticket_id))
        log_admin_action("Updated customer support ticket", f"Ticket #{ticket_id}: {status}")
        flash("Support ticket updated.", "success")
        return redirect(url_for("admin_support"))
    with get_db() as db:
        tickets = db.execute("SELECT * FROM support_tickets ORDER BY CASE status WHEN 'Open' THEN 0 WHEN 'In progress' THEN 1 ELSE 2 END,id DESC").fetchall()
    return render_template("admin_support.html", tickets=tickets)

@app.route("/about")
def about(): return render_template("about.html")
@app.route("/contact", methods=["GET", "POST"])
def contact():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip()
        phone = request.form.get("phone", "").strip()
        subject = request.form.get("subject", "").strip()
        message = request.form.get("message", "").strip()
        if not name or not subject or len(message) < 10:
            flash("Please provide your name, subject and a message of at least 10 characters.", "warning")
        else:
            with get_db() as db:
                db.execute("INSERT INTO support_tickets (customer_id,customer_name,email,phone,subject,message) VALUES (?,?,?,?,?,?)",
                           (session.get("customer_id"), name, email, phone, subject, message))
            flash("Your message has been received. Our customer care team will follow up.", "success")
            return redirect(url_for("contact"))
    return render_template("contact.html")
@app.route("/faq")
def faq(): return render_template("faq.html")
@app.route("/privacy")
def privacy_policy():
    body = """<h2>Information we collect</h2><p>When you register, place an order or send a support request, the website collects the information you submit, such as your name, email address, telephone number, delivery instructions and order details.</p><h2>How information is used</h2><p>Information is used to manage customer accounts, process orders, communicate about fulfilment and respond to support requests. The website should only be used with accurate contact details.</p><h2>Payments</h2><p>This project version records a selected payment method and a pending transaction reference. It does not collect card details, PINs or Mobile Money passwords and does not yet connect to an MTN or Airtel payment gateway.</p><h2>Data protection</h2><p>Access to customer and order records should be limited to authorised staff. Before public launch, the business must publish its final contact details, retention periods, lawful basis and data-subject request process, and review compliance with applicable Ugandan data protection requirements.</p><h2>Contact</h2><p>For privacy enquiries, contact MUNA MASAKA on 0788 278 808.</p>"""
    return render_template("policy.html", page_title="Privacy notice", body=body)

@app.route("/terms")
def terms_page():
    body = """<h2>Orders and availability</h2><p>Product descriptions, units, prices and stock shown online are catalogue information. An order request is subject to stock confirmation and acceptance by MUNA MASAKA.</p><h2>Prices and delivery</h2><p>Prices are displayed in Uganda shillings (UGX). Any delivery charges, minimum order requirements or applicable fees must be disclosed to the customer before the order is accepted. Confirm delivery coverage with customer care.</p><h2>Payments</h2><p>A pending transaction reference is not proof of payment. Do not send Mobile Money PINs or passwords to anyone. Payment is complete only when the merchant confirms receipt through the official provider channel.</p><h2>Returns and complaints</h2><p>Contact customer care promptly if an order is incorrect, damaged or incomplete. The business must confirm its final perishable-goods return, replacement and refund policy before commercial launch.</p><h2>Contact</h2><p>Telephone / WhatsApp: 0788 278 808. Instagram: @ugxclusive.</p>"""
    return render_template("policy.html", page_title="Shopping terms", body=body)

@app.route("/health")
def health(): return {"status":"ok", "application":"MUNA MASAKA Premium Grocery Shopping"}

@app.cli.command("create-admin")
def create_admin():
    """Create a management login interactively from the terminal."""
    import getpass
    username = input("Staff username: ").strip().lower()
    full_name = input("Staff full name: ").strip()
    password = getpass.getpass("Password (minimum 12 characters): ")
    if not username or not full_name or len(password) < 12:
        print("Username, full name and a password of at least 12 characters are required.")
        return
    with get_db() as db:
        try:
            db.execute("INSERT INTO staff_users (full_name,username,password_hash,role) VALUES (?,?,?,'admin')",
                       (full_name,username,generate_password_hash(password)))
        except sqlite3.IntegrityError:
            print("That username already exists."); return
    print("Management account created. Keep the password private.")


init_db()
if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG", "0") == "1")
