"""Order handling for a small online shop: stock, carts, discounts and invoices."""

from dataclasses import dataclass, field
from datetime import datetime

TAX_RATE = 0.17
FREE_SHIPPING_FROM = 5000


class OutOfStock(Exception):
    pass


@dataclass
class Product:
    sku: str
    title: str
    price: int
    stock: int = 0
    tags: list = field(default_factory=list)

    def is_available(self, quantity=1):
        return self.stock >= quantity

    def reserve(self, quantity):
        if not self.is_available(quantity):
            raise OutOfStock(f"{self.sku}: wanted {quantity}, have {self.stock}")
        self.stock -= quantity

    def release(self, quantity):
        self.stock += quantity


class Cart:
    """Items a customer has picked but not paid for."""

    def __init__(self, customer, coupon=None):
        self.customer = customer
        self.coupon = coupon
        self.lines = {}

    def add(self, product, quantity=1):
        if quantity <= 0:
            raise ValueError("quantity must be positive")
        product.reserve(quantity)
        if product.sku in self.lines:
            self.lines[product.sku][1] += quantity
        else:
            self.lines[product.sku] = [product, quantity]

    def remove(self, sku):
        """Take a line out of the cart and put its items back in stock."""
        if sku not in self.lines:
            return False
        product, quantity = self.lines.pop(sku)
        product.release(quantity)
        return True

    def subtotal(self):
        return sum(product.price * quantity for product, quantity in self.lines.values())

    def discount(self):
        """Money taken off by the coupon, in whole rupees."""
        if self.coupon is None:
            return 0
        kind, amount = self.coupon
        if kind == "percent":
            return self.subtotal() * amount // 100
        elif kind == "fixed":
            return min(amount, self.subtotal())
        return 0

    def shipping(self):
        if not self.lines:
            return 0
        return 0 if self.subtotal() >= FREE_SHIPPING_FROM else 250

    def total(self):
        taxable = self.subtotal() - self.discount()
        return round(taxable * (1 + TAX_RATE)) + self.shipping()

    def clear(self):
        for sku in list(self.lines):
            self.remove(sku)


class OrderBook:
    """Every order placed so far, newest last."""

    def __init__(self, clock=datetime.now):
        self.clock = clock
        self.orders = []

    def place(self, cart):
        if not cart.lines:
            return None
        order = {
            "number": len(self.orders) + 1,
            "customer": cart.customer,
            "placed": self.clock(),
            "items": {sku: quantity for sku, (_, quantity) in cart.lines.items()},
            "total": cart.total(),
            "status": "open",
        }
        self.orders.append(order)
        cart.lines = {}
        return order["number"]

    def find(self, number):
        for order in self.orders:
            if order["number"] == number:
                return order
        return None

    def ship(self, number):
        order = self.find(number)
        if order is None or order["status"] != "open":
            return False
        order["status"] = "shipped"
        return True

    def cancel(self, number, reason=""):
        order = self.find(number)
        if order is None:
            return False
        if order["status"] in ("shipped", "cancelled"):
            return False
        order["status"] = "cancelled"
        order["reason"] = reason or "not given"
        return True

    def by_customer(self, customer):
        return [order for order in self.orders if order["customer"] == customer]

    def revenue(self):
        total = 0
        for order in self.orders:
            if order["status"] == "cancelled":
                continue
            total += order["total"]
        return total


def format_money(amount):
    return f"Rs {amount:,}"


def invoice_text(order, catalogue):
    """Plain-text invoice for one order."""
    lines = [f"Invoice {order['number']} for {order['customer']}"]
    for sku, quantity in order["items"].items():
        product = catalogue[sku]
        lines.append(f"  {quantity} x {product.title}: {format_money(product.price * quantity)}")
    lines.append(f"Total: {format_money(order['total'])}")
    return "\n".join(lines)


def best_sellers(book, limit=3):
    counts = {}
    for order in book.orders:
        for sku, quantity in order["items"].items():
            counts[sku] = counts.get(sku, 0) + quantity
    return sorted(counts, key=lambda sku: (-counts[sku], sku))[:limit]


def low_stock(catalogue, threshold=5):
    return [sku for sku, product in sorted(catalogue.items()) if product.stock < threshold]
