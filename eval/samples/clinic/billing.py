"""Invoices, payments and overdue notices."""

from datetime import date

TAX = {"visit": 0, "lab": 5, "drug": 17}
INSURERS = {"StateLife": 80, "Jubilee": 60}


def tax_on(kind, amount):
    rate = TAX.get(kind)
    if rate is None:
        raise ValueError(f"unknown kind: {kind}")
    return round(amount * rate / 100, 2)


def insurer_share(insurer, amount):
    """What the insurer pays. Unknown insurers pay nothing."""
    if insurer in INSURERS:
        return round(amount * INSURERS[insurer] / 100, 2)
    else:
        return 0


def money(amount):
    sign = "-" if amount < 0 else ""
    return f"{sign}Rs {abs(amount):,.2f}"


class Invoice:
    count = 0

    def __init__(self, patient, issued, insurer=None):
        Invoice.count += 1
        self.number = Invoice.count
        self.patient = patient
        self.issued = issued
        self.insurer = insurer
        self.lines = []
        self.payments = []

    def add(self, kind, text, amount):
        """Add a line and return the invoice, so that calls can be chained."""
        if amount <= 0:
            raise ValueError("amounts are positive")
        self.lines.append((kind, text, amount, tax_on(kind, amount)))
        return self

    def total(self):
        return sum(amount + tax for _, _, amount, tax in self.lines)

    def due_from_patient(self):
        total = self.total()
        return total - insurer_share(self.insurer, total)

    def paid(self):
        return sum(amount for _, amount in self.payments)

    def balance(self):
        return round(self.due_from_patient() - self.paid(), 2)

    def pay(self, day, amount):
        """Record a payment. Returns the change if it was too much."""
        change = 0
        if amount > self.balance():
            change = amount - self.balance()
            amount = self.balance()
        self.payments.append((day, amount))
        return round(change, 2)

    def is_overdue(self, today, days=30):
        if self.balance() <= 0:
            return False
        return (today - self.issued).days > days


def print_invoice(invoice):
    print(f"Invoice {invoice.number:03} for {invoice.patient}, {invoice.issued}")
    for kind, text, amount, tax in invoice.lines:
        extra = f" + {money(tax)} tax" if tax else ""
        print(f"  {kind:<6}{text:<18}{money(amount):>14}{extra}")
    print(f"  total {money(invoice.total())}, patient owes {money(invoice.balance())}")


def notice(invoice, today):
    """The letter for an overdue invoice. It gets sharper with time."""
    late = (today - invoice.issued).days - 30
    if late > 60:
        tone = "Final notice"
    elif late > 30:
        tone = "Second reminder"
    else:
        tone = "Reminder"
    return f"{tone}: {invoice.patient}, please pay {money(invoice.balance())} ({late} days late)"


def income_by_month(invoices):
    months = {}
    for invoice in invoices:
        for day, amount in invoice.payments:
            key = day.strftime("%Y-%m")
            months.setdefault(key, []).append(amount)
    return {month: round(sum(parts), 2) for month, parts in sorted(months.items())}


def biggest_debtors(invoices, n=2):
    owing = [i for i in invoices if i.balance() > 0]
    owing.sort(key=lambda i: (-i.balance(), i.patient))
    return [(i.patient, i.balance()) for i in owing[:n]]


def main():
    first = Invoice("Amna", date(2026, 1, 5), "StateLife")
    first.add("visit", "consultation", 2500).add("lab", "blood count", 1200)
    second = Invoice("Bilal", date(2026, 1, 20))
    second.add("drug", "antibiotic", 640.5).add("visit", "follow-up", 1500)
    third = Invoice("Celia", date(2026, 3, 1), "Unknown")
    third.add("lab", "x-ray", 3000)
    invoices = [first, second, third]
    print("change:", money(first.pay(date(2026, 1, 9), 1000)))
    second.pay(date(2026, 2, 2), 500)
    for invoice in invoices:
        print_invoice(invoice)
    today = date(2026, 4, 10)
    for invoice in invoices:
        if invoice.is_overdue(today):
            print(notice(invoice, today))
    print(income_by_month(invoices))
    print(biggest_debtors(invoices))


if __name__ == "__main__":
    main()
