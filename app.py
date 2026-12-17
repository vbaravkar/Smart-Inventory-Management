import os
import traceback
from contextlib import contextmanager
from decimal import Decimal, InvalidOperation
from functools import wraps

import psycopg2
from psycopg2 import IntegrityError
from flask import (
    Flask, render_template, render_template_string, request,
    redirect, url_for, session, flash, get_flashed_messages
)
from werkzeug.security import generate_password_hash, check_password_hash


# ============================================================
# APP + DATABASE CONFIG
# ============================================================

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "shriram_store_secret_key")

DB_CONFIG = {
    "host": os.environ.get("DB_HOST", "localhost"),
    "database": os.environ.get("DB_NAME", "shriramstoredb"),
    "user": os.environ.get("DB_USER", "postgres"),
    "password": os.environ.get("DB_PASSWORD", "1905"),
    "port": int(os.environ.get("DB_PORT", 5432)),
}


def get_db_connection():
    return psycopg2.connect(**DB_CONFIG)


@contextmanager
def db():
    """Yields (conn, cursor); commits on success, rolls back on error."""
    conn = get_db_connection()
    try:
        cur = conn.cursor()
        yield conn, cur
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def fetch_all(sql, params=()):
    with db() as (_, cur):
        cur.execute(sql, params)
        return cur.fetchall()


def fetch_one(sql, params=()):
    with db() as (_, cur):
        cur.execute(sql, params)
        return cur.fetchone()


def execute(sql, params=()):
    with db() as (_, cur):
        cur.execute(sql, params)
        return cur.rowcount


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapper


def to_int(value, label, minimum=None):
    try:
        number = int(str(value).strip())
    except (ValueError, TypeError):
        raise ValueError(f"Please enter a valid {label}.")
    if minimum is not None and number < minimum:
        raise ValueError(f"{label.capitalize()} must be at least {minimum}.")
    return number


def to_decimal(value, label):
    try:
        number = Decimal(str(value).strip())
    except (InvalidOperation, ValueError, TypeError):
        raise ValueError(f"Please enter a valid {label}.")
    if number < 0:
        raise ValueError(f"{label.capitalize()} cannot be negative.")
    return number


def text_field(name, default=""):
    return request.form.get(name, default).strip()


# ============================================================
# CREATE ALL TABLES
# ============================================================

def create_tables():
    statements = [
        """CREATE TABLE IF NOT EXISTS users (
            user_id SERIAL PRIMARY KEY,
            username VARCHAR(100) UNIQUE NOT NULL,
            password VARCHAR(255) NOT NULL)""",

        """CREATE TABLE IF NOT EXISTS customer (
            c_id SERIAL PRIMARY KEY,
            c_name VARCHAR(100) NOT NULL,
            c_phone VARCHAR(15),
            c_address VARCHAR(200))""",

        """CREATE TABLE IF NOT EXISTS supplier (
            s_id SERIAL PRIMARY KEY,
            s_name VARCHAR(100) NOT NULL,
            email VARCHAR(100),
            scontact VARCHAR(15))""",

        """CREATE TABLE IF NOT EXISTS product (
            p_id SERIAL PRIMARY KEY,
            p_name VARCHAR(100) NOT NULL,
            p_price DECIMAL(10,2) NOT NULL,
            p_quantity INT NOT NULL,
            p_expd DATE,
            s_id INT,
            CONSTRAINT fk_product_supplier
                FOREIGN KEY (s_id) REFERENCES supplier(s_id))""",

        """CREATE TABLE IF NOT EXISTS staff (
            staff_id INT PRIMARY KEY)""",

        """CREATE TABLE IF NOT EXISTS inventory (
            i_id SERIAL PRIMARY KEY,
            p_id INT,
            i_quantity INT,
            current_qn INT,
            stock_in INT,
            stock_out INT,
            CONSTRAINT fk_inventory_product
                FOREIGN KEY (p_id) REFERENCES product(p_id))""",

        """CREATE TABLE IF NOT EXISTS billing (
            b_id SERIAL PRIMARY KEY,
            bill_date DATE DEFAULT CURRENT_DATE,
            c_id INT,
            p_id INT,
            staff_id INT,
            b_quantity INT NOT NULL,
            b_price DECIMAL(10,2) NOT NULL,
            subtotal DECIMAL(10,2),
            GST DECIMAL(10,2),
            b_total DECIMAL(10,2),
            CONSTRAINT fk_billing_customer
                FOREIGN KEY (c_id) REFERENCES customer(c_id),
            CONSTRAINT fk_billing_product
                FOREIGN KEY (p_id) REFERENCES product(p_id),
            CONSTRAINT fk_billing_staff
                FOREIGN KEY (staff_id) REFERENCES staff(staff_id))""",

        """CREATE TABLE IF NOT EXISTS sales (
            sale_id SERIAL PRIMARY KEY,
            sales_date DATE DEFAULT CURRENT_DATE,
            c_id INT,
            p_id INT,
            quantity INT NOT NULL,
            CONSTRAINT fk_sales_customer
                FOREIGN KEY (c_id) REFERENCES customer(c_id),
            CONSTRAINT fk_sales_product
                FOREIGN KEY (p_id) REFERENCES product(p_id))""",
    ]

    try:
        with db() as (_, cur):
            for sql in statements:
                cur.execute(sql)
        print("All tables are ready.")
    except Exception as e:
        print("TABLE CREATION ERROR:", e)


# ============================================================
# HOME / AUTH
# ============================================================

@app.route("/")
def home():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return render_template("home.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    success = " ".join(get_flashed_messages(category_filter=["success"])) or None

    if request.method == "POST":
        username = text_field("username")
        password = text_field("password")

        if not username or not password:
            return render_template(
                "login.html", error="Please enter username and password."
            )

        try:
            user = fetch_one(
                "SELECT user_id, username, password FROM users WHERE username = %s",
                (username,),
            )
        except Exception as e:
            print("LOGIN ERROR:", e)
            return render_template(
                "login.html", error="Database error. Please check PostgreSQL."
            )

        valid = False
        if user:
            stored = user[2]
            if stored.startswith(("pbkdf2:", "scrypt:")):
                valid = check_password_hash(stored, password)
            else:
                # old accounts saved with plain text passwords
                valid = stored == password

        if valid:
            session["user_id"] = user[0]
            session["username"] = user[1]
            return redirect(url_for("dashboard"))

        return render_template("login.html", error="Invalid username or password.")

    return render_template("login.html", success=success)


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = text_field("username")
        password = text_field("password")
        confirm = text_field("confirm_password")

        error = None
        if not username or not password:
            error = "Please enter username and password."
        elif len(username) < 3:
            error = "Username must contain at least 3 characters."
        elif len(password) < 6:
            error = "Password must contain at least 6 characters."
        elif password != confirm:
            error = "Password and Confirm Password do not match."

        if error:
            return render_template("register.html", error=error)

        try:
            execute(
                "INSERT INTO users (username, password) VALUES (%s, %s)",
                (username, generate_password_hash(password)),
            )
        except IntegrityError:
            return render_template("register.html", error="Username already exists.")
        except Exception as e:
            print("REGISTER ERROR:", e)
            return render_template("register.html", error="Registration failed.")

        flash("Registration successful. Please login.", "success")
        return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# ============================================================
# DASHBOARD
# ============================================================

@app.route("/dashboard")
@login_required
def dashboard():
    counts = {}
    error = None
    tables = {
        "product_count": "product",
        "customer_count": "customer",
        "supplier_count": "supplier",
        "staff_count": "staff",
        "bill_count": "billing",
        "sales_count": "sales",
    }
    try:
        with db() as (_, cur):
            for key, table in tables.items():
                cur.execute(f"SELECT COUNT(*) FROM {table}")
                counts[key] = cur.fetchone()[0]
    except Exception as e:
        print("DASHBOARD ERROR:", e)
        error = "Could not load dashboard data: " + str(e)
        counts = {key: 0 for key in tables}

    return render_template(
        "dashboard.html", username=session.get("username", "User"),
        error=error, **counts
    )


# ============================================================
# SUPPLIERS
# ============================================================

def read_supplier_form():
    s_name = text_field("s_name")
    email = text_field("email")
    scontact = text_field("scontact")

    if not s_name:
        raise ValueError("Supplier name is required.")
    if scontact and (not scontact.isdigit() or len(scontact) != 10):
        raise ValueError("Contact number must contain exactly 10 digits.")

    return s_name, email or None, scontact or None


@app.route("/suppliers", methods=["GET", "POST"])
@login_required
def suppliers():
    if request.method == "POST":
        try:
            execute(
                "INSERT INTO supplier (s_name, email, scontact) VALUES (%s, %s, %s)",
                read_supplier_form(),
            )
            flash("Supplier added successfully.", "success")
        except ValueError as e:
            flash(str(e), "error")
        except Exception as e:
            print("SUPPLIER ERROR:", e)
            flash("Unable to add supplier: " + str(e), "error")
        return redirect(url_for("suppliers"))

    rows = fetch_all(
        "SELECT s_id, s_name, email, scontact FROM supplier ORDER BY s_id DESC"
    )
    return render_template("suppliers.html", suppliers=rows)


@app.route("/add_supplier", methods=["POST"])
@login_required
def add_supplier():
    return suppliers()


@app.route("/edit_supplier/<int:s_id>", methods=["GET", "POST"])
@login_required
def edit_supplier(s_id):
    if request.method == "POST":
        try:
            execute(
                "UPDATE supplier SET s_name=%s, email=%s, scontact=%s WHERE s_id=%s",
                read_supplier_form() + (s_id,),
            )
            flash("Supplier updated successfully.", "success")
            return redirect(url_for("suppliers"))
        except ValueError as e:
            flash(str(e), "error")
            return redirect(url_for("edit_supplier", s_id=s_id))

    row = fetch_one(
        "SELECT s_id, s_name, email, scontact FROM supplier WHERE s_id=%s", (s_id,)
    )
    if not row:
        flash("Supplier not found.", "error")
        return redirect(url_for("suppliers"))

    fields = [
        {"name": "s_name", "label": "Supplier Name", "type": "text",
         "value": row[1], "attrs": "required"},
        {"name": "email", "label": "Email", "type": "email",
         "value": row[2], "attrs": ""},
        {"name": "scontact", "label": "Contact Number", "type": "tel",
         "value": row[3], "attrs": 'maxlength="10" pattern="[0-9]{10}"'},
    ]
    return render_template(
        "edit_form.html", title="Edit Supplier", fields=fields,
        cancel_url=url_for("suppliers")
    )


def delete_row(table, column, row_id, endpoint, label):
    """Delete one row; show a friendly message if other tables use it."""
    try:
        deleted = execute(f"DELETE FROM {table} WHERE {column} = %s", (row_id,))
        if deleted:
            flash(f"{label} deleted successfully.", "success")
        else:
            flash(f"{label} not found.", "error")
    except IntegrityError:
        flash(f"{label} cannot be deleted because other records use it.", "error")
    except Exception as e:
        print(f"DELETE {table} ERROR:", e)
        flash(f"Unable to delete {label.lower()}.", "error")
    return redirect(url_for(endpoint))


@app.route("/delete_supplier/<int:s_id>")
@login_required
def delete_supplier(s_id):
    return delete_row("supplier", "s_id", s_id, "suppliers", "Supplier")


# ============================================================
# PRODUCTS
# ============================================================

@app.route("/products", methods=["GET", "POST"])
@login_required
def products():
    if request.method == "POST":
        try:
            p_name = text_field("p_name")
            if not p_name:
                raise ValueError("Product name is required.")

            price = to_decimal(text_field("p_price"), "product price")
            quantity = to_int(text_field("p_quantity"), "quantity", 0)
            p_expd = text_field("p_expd") or None

            s_id = text_field("s_id")
            supplier_id = to_int(s_id, "supplier", 1) if s_id else None

            if supplier_id is not None and not fetch_one(
                "SELECT 1 FROM supplier WHERE s_id=%s", (supplier_id,)
            ):
                raise ValueError("Selected supplier does not exist.")

            execute(
                """INSERT INTO product (p_name, p_price, p_quantity, p_expd, s_id)
                   VALUES (%s, %s, %s, %s, %s)""",
                (p_name, price, quantity, p_expd, supplier_id),
            )
            flash("Product added successfully.", "success")
        except ValueError as e:
            flash(str(e), "error")
        except Exception as e:
            print("PRODUCT ERROR:", e)
            flash("Unable to add product: " + str(e), "error")
        return redirect(url_for("products"))

    product_list = fetch_all(
        """SELECT p.p_id, p.p_name, p.p_price, p.p_quantity, p.p_expd,
                  p.s_id, s.s_name
           FROM product p LEFT JOIN supplier s ON p.s_id = s.s_id
           ORDER BY p.p_id DESC"""
    )
    supplier_list = fetch_all("SELECT s_id, s_name FROM supplier ORDER BY s_name")
    return render_template(
        "products.html", products=product_list, suppliers=supplier_list
    )


@app.route("/delete_product/<int:p_id>")
@login_required
def delete_product(p_id):
    return delete_row("product", "p_id", p_id, "products", "Product")


# ============================================================
# CUSTOMERS
# ============================================================

def read_customer_form():
    c_name = text_field("c_name")
    c_phone = text_field("c_phone")
    c_address = text_field("c_address")

    if not c_name or not c_name.replace(" ", "").isalpha():
        raise ValueError("Customer name should contain letters only.")
    if not c_phone.isdigit() or len(c_phone) != 10:
        raise ValueError("Phone number must contain exactly 10 digits.")

    return c_name, c_phone, c_address or None


@app.route("/customers")
@login_required
def customers():
    rows = fetch_all(
        "SELECT c_id, c_name, c_phone, c_address FROM customer ORDER BY c_id DESC"
    )
    return render_template("customers.html", customers=rows)


@app.route("/add_customer", methods=["POST"])
@login_required
def add_customer():
    try:
        execute(
            "INSERT INTO customer (c_name, c_phone, c_address) VALUES (%s, %s, %s)",
            read_customer_form(),
        )
        flash("Customer added successfully.", "success")
    except ValueError as e:
        flash(str(e), "error")
    except Exception as e:
        print("ADD CUSTOMER ERROR:", e)
        flash("Unable to add customer: " + str(e), "error")
    return redirect(url_for("customers"))


@app.route("/edit_customer/<int:c_id>", methods=["GET", "POST"])
@login_required
def edit_customer(c_id):
    if request.method == "POST":
        try:
            execute(
                "UPDATE customer SET c_name=%s, c_phone=%s, c_address=%s WHERE c_id=%s",
                read_customer_form() + (c_id,),
            )
            flash("Customer updated successfully.", "success")
            return redirect(url_for("customers"))
        except ValueError as e:
            flash(str(e), "error")
            return redirect(url_for("edit_customer", c_id=c_id))

    row = fetch_one(
        "SELECT c_id, c_name, c_phone, c_address FROM customer WHERE c_id=%s", (c_id,)
    )
    if not row:
        flash("Customer not found.", "error")
        return redirect(url_for("customers"))

    fields = [
        {"name": "c_name", "label": "Customer Name", "type": "text",
         "value": row[1], "attrs": 'required pattern="[A-Za-z ]+"'},
        {"name": "c_phone", "label": "Phone Number", "type": "tel",
         "value": row[2], "attrs": 'required maxlength="10" pattern="[0-9]{10}"'},
        {"name": "c_address", "label": "Address", "type": "text",
         "value": row[3], "attrs": ""},
    ]
    return render_template(
        "edit_form.html", title="Edit Customer", fields=fields,
        cancel_url=url_for("customers")
    )


@app.route("/delete_customer/<int:c_id>")
@login_required
def delete_customer(c_id):
    return delete_row("customer", "c_id", c_id, "customers", "Customer")


# ============================================================
# STAFF
# ============================================================

@app.route("/staff")
@login_required
def staff():
    rows = fetch_all("SELECT staff_id FROM staff ORDER BY staff_id")
    return render_template("staff.html", staff=rows)


@app.route("/add_staff", methods=["POST"])
@login_required
def add_staff():
    try:
        staff_id = to_int(text_field("staff_id"), "staff ID", 1)
        execute("INSERT INTO staff (staff_id) VALUES (%s)", (staff_id,))
        flash("Staff added successfully.", "success")
    except ValueError as e:
        flash(str(e), "error")
    except IntegrityError:
        flash("This Staff ID already exists.", "error")
    except Exception as e:
        print("ADD STAFF ERROR:", e)
        flash("Unable to add staff: " + str(e), "error")
    return redirect(url_for("staff"))


@app.route("/delete_staff/<int:staff_id>")
@login_required
def delete_staff(staff_id):
    return delete_row("staff", "staff_id", staff_id, "staff", "Staff")


# ============================================================
# INVENTORY
# ============================================================

def read_inventory_form(include_product=True):
    values = []
    if include_product:
        values.append(to_int(text_field("p_id"), "product ID", 1))
    values.append(to_int(text_field("i_quantity"), "inventory quantity", 0))
    values.append(to_int(text_field("current_qn"), "current quantity", 0))
    values.append(to_int(text_field("stock_in"), "stock in", 0))
    values.append(to_int(text_field("stock_out"), "stock out", 0))
    return tuple(values)


@app.route("/inventory")
@login_required
def inventory():
    rows = fetch_all(
        """SELECT i_id, p_id, i_quantity, current_qn, stock_in, stock_out
           FROM inventory ORDER BY i_id DESC"""
    )
    return render_template("inventory.html", inventory=rows)


@app.route("/add_inventory", methods=["POST"])
@login_required
def add_inventory():
    try:
        execute(
            """INSERT INTO inventory
               (p_id, i_quantity, current_qn, stock_in, stock_out)
               VALUES (%s, %s, %s, %s, %s)""",
            read_inventory_form(),
        )
        flash("Inventory added successfully.", "success")
    except ValueError as e:
        flash(str(e), "error")
    except IntegrityError:
        flash("Product ID does not exist.", "error")
    except Exception as e:
        print("ADD INVENTORY ERROR:", e)
        flash("Unable to add inventory: " + str(e), "error")
    return redirect(url_for("inventory"))


@app.route("/edit_inventory/<int:i_id>", methods=["GET", "POST"])
@login_required
def edit_inventory(i_id):
    if request.method == "POST":
        try:
            execute(
                """UPDATE inventory SET i_quantity=%s, current_qn=%s,
                   stock_in=%s, stock_out=%s WHERE i_id=%s""",
                read_inventory_form(include_product=False) + (i_id,),
            )
            flash("Inventory updated successfully.", "success")
            return redirect(url_for("inventory"))
        except ValueError as e:
            flash(str(e), "error")
            return redirect(url_for("edit_inventory", i_id=i_id))

    row = fetch_one(
        """SELECT i_id, p_id, i_quantity, current_qn, stock_in, stock_out
           FROM inventory WHERE i_id=%s""", (i_id,)
    )
    if not row:
        flash("Inventory record not found.", "error")
        return redirect(url_for("inventory"))

    num = 'type="number" min="0" required'
    fields = [
        {"name": "i_quantity", "label": "Inventory Quantity", "type": "number",
         "value": row[2], "attrs": 'min="0" required'},
        {"name": "current_qn", "label": "Current Quantity", "type": "number",
         "value": row[3], "attrs": 'min="0" required'},
        {"name": "stock_in", "label": "Stock In", "type": "number",
         "value": row[4], "attrs": 'min="0" required'},
        {"name": "stock_out", "label": "Stock Out", "type": "number",
         "value": row[5], "attrs": 'min="0" required'},
    ]
    return render_template(
        "edit_form.html", title=f"Edit Inventory (Product ID {row[1]})",
        fields=fields, cancel_url=url_for("inventory")
    )


@app.route("/delete_inventory/<int:i_id>")
@login_required
def delete_inventory(i_id):
    return delete_row("inventory", "i_id", i_id, "inventory", "Inventory record")


# ============================================================
# BILLING
# ============================================================

def read_bill_form():
    c_id = to_int(text_field("c_id"), "customer ID", 1)
    p_id = to_int(text_field("p_id"), "product ID", 1)
    staff_id = to_int(text_field("staff_id"), "staff ID", 1)
    quantity = to_int(text_field("b_quantity"), "quantity", 1)
    price = to_decimal(text_field("b_price"), "price")
    gst_rate = to_decimal(text_field("gst_rate", "5") or "5", "GST rate")

    # Always recalculate on the server; never trust browser totals
    cent = Decimal("0.01")
    subtotal = (price * quantity).quantize(cent)
    gst = (subtotal * gst_rate / 100).quantize(cent)
    total = subtotal + gst

    return c_id, p_id, staff_id, quantity, price, subtotal, gst, total


@app.route("/billing")
@login_required
def billing():
    rows = fetch_all(
        """SELECT b_id, bill_date, c_id, p_id, staff_id, b_quantity,
                  b_price, subtotal, gst, b_total
           FROM billing ORDER BY b_id DESC"""
    )
    return render_template("billing.html", bills=rows)


@app.route("/add_billing", methods=["POST"])
@login_required
def add_billing():
    try:
        execute(
            """INSERT INTO billing
               (c_id, p_id, staff_id, b_quantity, b_price, subtotal, gst, b_total)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s)""",
            read_bill_form(),
        )
        flash("Bill created successfully.", "success")
    except ValueError as e:
        flash(str(e), "error")
    except IntegrityError:
        flash("Customer ID, Product ID or Staff ID does not exist.", "error")
    except Exception as e:
        print("ADD BILLING ERROR:", e)
        flash("Unable to create bill: " + str(e), "error")
    return redirect(url_for("billing"))


@app.route("/edit_billing/<int:b_id>", methods=["GET", "POST"])
@login_required
def edit_billing(b_id):
    if request.method == "POST":
        try:
            execute(
                """UPDATE billing SET c_id=%s, p_id=%s, staff_id=%s,
                   b_quantity=%s, b_price=%s, subtotal=%s, gst=%s, b_total=%s
                   WHERE b_id=%s""",
                read_bill_form() + (b_id,),
            )
            flash("Bill updated successfully.", "success")
            return redirect(url_for("billing"))
        except ValueError as e:
            flash(str(e), "error")
        except IntegrityError:
            flash("Customer ID, Product ID or Staff ID does not exist.", "error")
        return redirect(url_for("edit_billing", b_id=b_id))

    row = fetch_one(
        """SELECT b_id, c_id, p_id, staff_id, b_quantity, b_price, subtotal, gst
           FROM billing WHERE b_id=%s""", (b_id,)
    )
    if not row:
        flash("Bill not found.", "error")
        return redirect(url_for("billing"))

    subtotal, gst = row[6] or 0, row[7] or 0
    rate = str(int(round(float(gst) / float(subtotal) * 100))) if subtotal else "5"
    rate_options = [("5", "5%"), ("12", "12%"), ("18", "18%")]
    if rate not in [value for value, _ in rate_options]:
        rate_options.append((rate, rate + "%"))

    fields = [
        {"name": "c_id", "label": "Customer ID", "type": "number",
         "value": row[1], "attrs": 'min="1" required'},
        {"name": "p_id", "label": "Product ID", "type": "number",
         "value": row[2], "attrs": 'min="1" required'},
        {"name": "staff_id", "label": "Staff ID", "type": "number",
         "value": row[3], "attrs": 'min="1" required'},
        {"name": "b_quantity", "label": "Quantity", "type": "number",
         "value": row[4], "attrs": 'min="1" required'},
        {"name": "b_price", "label": "Product Price", "type": "number",
         "value": row[5], "attrs": 'min="0" step="0.01" required'},
        {"name": "gst_rate", "label": "GST Rate", "type": "select",
         "value": rate, "options": rate_options},
    ]
    return render_template(
        "edit_form.html", title=f"Edit Bill {b_id}", fields=fields,
        cancel_url=url_for("billing")
    )


@app.route("/delete_billing/<int:b_id>")
@login_required
def delete_billing(b_id):
    return delete_row("billing", "b_id", b_id, "billing", "Bill")


PRINT_TEMPLATE = """
<!DOCTYPE html>
<html><head><meta charset="UTF-8"><title>Bill {{ b[0] }}</title>
<style>
 body{font-family:Arial,sans-serif;max-width:600px;margin:30px auto;color:#333}
 h1{color:#4d318c;text-align:center;margin-bottom:4px}
 p.c{text-align:center;color:#777;margin-top:0}
 table{width:100%;border-collapse:collapse;margin-top:20px}
 td{padding:9px;border-bottom:1px solid #ddd}
 td:first-child{font-weight:bold;width:45%}
 .t td{font-size:18px;color:#2e7d32}
 button{margin-top:20px;padding:10px 20px}
 @media print{button{display:none}}
</style></head><body>
<h1>Shriram General Store</h1><p class="c">Tax Invoice</p>
<table>
<tr><td>Bill ID</td><td>{{ b[0] }}</td></tr>
<tr><td>Date</td><td>{{ b[1] }}</td></tr>
<tr><td>Customer</td><td>{{ b[2] or b[10] }}</td></tr>
<tr><td>Product</td><td>{{ b[3] or b[11] }}</td></tr>
<tr><td>Staff ID</td><td>{{ b[4] }}</td></tr>
<tr><td>Quantity</td><td>{{ b[5] }}</td></tr>
<tr><td>Price</td><td>₹{{ "%.2f"|format(b[6] or 0) }}</td></tr>
<tr><td>Subtotal</td><td>₹{{ "%.2f"|format(b[7] or 0) }}</td></tr>
<tr><td>GST</td><td>₹{{ "%.2f"|format(b[8] or 0) }}</td></tr>
<tr class="t"><td>Total</td><td>₹{{ "%.2f"|format(b[9] or 0) }}</td></tr>
</table>
<button onclick="window.print()">Print</button>
</body></html>
"""


@app.route("/print_bill/<int:b_id>")
@login_required
def print_bill(b_id):
    row = fetch_one(
        """SELECT b.b_id, b.bill_date, c.c_name, p.p_name, b.staff_id,
                  b.b_quantity, b.b_price, b.subtotal, b.gst, b.b_total,
                  b.c_id, b.p_id
           FROM billing b
           LEFT JOIN customer c ON b.c_id = c.c_id
           LEFT JOIN product p ON b.p_id = p.p_id
           WHERE b.b_id = %s""", (b_id,)
    )
    if not row:
        flash("Bill not found.", "error")
        return redirect(url_for("billing"))
    return render_template_string(PRINT_TEMPLATE, b=row)


# ============================================================
# SALES
# ============================================================

def read_sale_form():
    return (
        to_int(text_field("c_id"), "customer", 1),
        to_int(text_field("p_id"), "product", 1),
        to_int(text_field("quantity"), "quantity", 1),
    )


@app.route("/sales")
@login_required
def sales():
    rows = fetch_all(
        """SELECT s.sale_id, s.sales_date, c.c_name, p.p_name, s.quantity
           FROM sales s
           LEFT JOIN customer c ON s.c_id = c.c_id
           LEFT JOIN product p ON s.p_id = p.p_id
           ORDER BY s.sale_id DESC"""
    )
    customer_list = fetch_all("SELECT c_id, c_name FROM customer ORDER BY c_name")
    product_list = fetch_all("SELECT p_id, p_name FROM product ORDER BY p_name")
    return render_template(
        "sales.html", sales=rows, customers=customer_list, products=product_list
    )


@app.route("/add_sale", methods=["POST"])
@login_required
def add_sale():
    try:
        execute(
            "INSERT INTO sales (c_id, p_id, quantity) VALUES (%s, %s, %s)",
            read_sale_form(),
        )
        flash("Sale added successfully.", "success")
    except ValueError as e:
        flash(str(e), "error")
    except IntegrityError:
        flash("Selected customer or product does not exist.", "error")
    except Exception as e:
        print("ADD SALE ERROR:", e)
        flash("Unable to add sale: " + str(e), "error")
    return redirect(url_for("sales"))


@app.route("/edit_sale/<int:sale_id>", methods=["GET", "POST"])
@login_required
def edit_sale(sale_id):
    if request.method == "POST":
        try:
            execute(
                "UPDATE sales SET c_id=%s, p_id=%s, quantity=%s WHERE sale_id=%s",
                read_sale_form() + (sale_id,),
            )
            flash("Sale updated successfully.", "success")
            return redirect(url_for("sales"))
        except ValueError as e:
            flash(str(e), "error")
        except IntegrityError:
            flash("Selected customer or product does not exist.", "error")
        return redirect(url_for("edit_sale", sale_id=sale_id))

    row = fetch_one(
        "SELECT sale_id, c_id, p_id, quantity FROM sales WHERE sale_id=%s", (sale_id,)
    )
    if not row:
        flash("Sale not found.", "error")
        return redirect(url_for("sales"))

    customer_opts = [
        (str(c[0]), c[1])
        for c in fetch_all("SELECT c_id, c_name FROM customer ORDER BY c_name")
    ]
    product_opts = [
        (str(p[0]), p[1])
        for p in fetch_all("SELECT p_id, p_name FROM product ORDER BY p_name")
    ]
    fields = [
        {"name": "c_id", "label": "Customer", "type": "select",
         "value": row[1], "options": customer_opts},
        {"name": "p_id", "label": "Product", "type": "select",
         "value": row[2], "options": product_opts},
        {"name": "quantity", "label": "Quantity", "type": "number",
         "value": row[3], "attrs": 'min="1" required'},
    ]
    return render_template(
        "edit_form.html", title=f"Edit Sale {sale_id}", fields=fields,
        cancel_url=url_for("sales")
    )


@app.route("/delete_sale/<int:sale_id>")
@login_required
def delete_sale(sale_id):
    return delete_row("sales", "sale_id", sale_id, "sales", "Sale")


# ============================================================
# REPORTS
# ============================================================

@app.route("/reports")
@login_required
def reports():
    total_sales = fetch_one("SELECT COALESCE(SUM(b_total), 0) FROM billing")[0]
    total_bills = fetch_one("SELECT COUNT(*) FROM billing")[0]
    total_customers = fetch_one("SELECT COUNT(*) FROM customer")[0]
    total_products = fetch_one("SELECT COUNT(*) FROM product")[0]

    sales_report = fetch_all(
        """SELECT s.sale_id, s.sales_date, c.c_name, p.p_name, s.quantity
           FROM sales s
           LEFT JOIN customer c ON s.c_id = c.c_id
           LEFT JOIN product p ON s.p_id = p.p_id
           ORDER BY s.sale_id DESC"""
    )
    product_report = fetch_all(
        """SELECT p.p_id, p.p_name, COALESCE(SUM(s.quantity), 0)
           FROM product p LEFT JOIN sales s ON s.p_id = p.p_id
           GROUP BY p.p_id, p.p_name
           ORDER BY 3 DESC, p.p_name"""
    )
    return render_template(
        "reports.html",
        total_sales="%.2f" % total_sales,
        total_bills=total_bills,
        total_customers=total_customers,
        total_products=total_products,
        sales_report=sales_report,
        product_report=product_report,
    )


# ============================================================
# ERROR PAGES
# ============================================================

@app.errorhandler(404)
def page_not_found(error):
    return (
        "<h2>404 - Page Not Found</h2>"
        "<p>The requested page does not exist.</p>"
        '<a href="/dashboard">Go to Dashboard</a>',
        404,
    )


@app.errorhandler(500)
def internal_server_error(error):
    print("\n" + "=" * 46)
    print("FLASK 500 ERROR")
    print("=" * 46)
    traceback.print_exc()
    print("=" * 46 + "\n")
    return (
        "<h2>Application Error</h2>"
        "<p>Something went wrong. Check the terminal for the exact error.</p>"
        '<a href="/dashboard">Go to Dashboard</a>',
        500,
    )


# ============================================================
# START
# ============================================================

if __name__ == "__main__":
    create_tables()
    print("Open http://127.0.0.1:5000")
    app.run(host="127.0.0.1", port=5000, debug=True)
