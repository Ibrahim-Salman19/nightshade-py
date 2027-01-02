"""Library management utility for the CS department reading room.

Tracks books, members and loans, computes late fees and prints a small
report. Written for the second-semester programming lab.
"""

import json
from datetime import date, timedelta

LOAN_DAYS = 14
FEE_PER_DAY = 5  # rupees per late day
MAX_LOANS = 3


class Library:
    """In-memory catalogue of books, members and active loans."""

    def __init__(self, name):
        self.name = name
        self.books = dict()
        self.members = {}
        self.loans = list()
        self.history = []

    def add_book(self, isbn, title, author, copies=1):
        """Register a book, or add more copies if it already exists."""
        if isbn not in self.books:
            self.books[isbn] = {"title": title, "author": author, "copies": copies}
        else:
            self.books[isbn]["copies"] += copies

    def add_member(self, member_id, name, kind="student"):
        if member_id in self.members:
            return False
        else:
            self.members[member_id] = {"name": name, "kind": kind, "fines": 0}
            return True

    def available(self, isbn):
        if isbn not in self.books:
            return 0
        on_loan = 0
        for loan in self.loans:
            if loan["isbn"] == isbn:
                on_loan += 1
        return self.books[isbn]["copies"] - on_loan

    def loans_of(self, member_id):
        result = []
        for loan in self.loans:
            if loan["member"] == member_id:
                result.append(loan)
        return result

    def checkout(self, member_id, isbn, today):
        """Lend a book. Returns the due date, or None if the loan is refused."""
        if member_id not in self.members:
            return None
        limit = MAX_LOANS if not self.members[member_id]["kind"] == "staff" else MAX_LOANS * 2
        if len(self.loans_of(member_id)) >= limit:
            return
        if self.available(isbn) <= 0:
            return None
        due = today + timedelta(days=LOAN_DAYS)
        self.loans.append({"member": member_id, "isbn": isbn, "due": due})
        return due

    def checkin(self, member_id, isbn, today):
        for loan in self.loans:
            if loan["member"] == member_id and loan["isbn"] == isbn:
                fee = late_fee(loan["due"], today)
                self.members[member_id]["fines"] += fee
                self.loans.remove(loan)
                self.history.append((member_id, isbn, fee))
                return fee
        return None

    def renew(self, member_id, isbn): ...


def late_fee(due, returned):
    """Late fee in rupees for a book returned on `returned`."""
    days = (returned - due).days
    if days <= 0:
        return 0
    fee = days * FEE_PER_DAY
    return min(fee, 500)


def grade_member(fines):
    if fines == 0:
        label = "good standing"
    else:
        label = "has dues"
    return label


def summary(library):
    counts = {}
    for kind in ("student", "staff", "guest"):
        counts[kind] = 0
    for member in library.members.values():
        counts[member["kind"]] += 1
    report = dict()
    report["library"] = library.name
    report["books"] = sorted(b["title"] for b in library.books.values())
    report["members"] = counts
    report["active_loans"] = len(library.loans)
    return report


def find_overdue(library, today):
    overdue = []
    for loan in library.loans:
        if loan["due"] < today:
            overdue.append(loan)
        else:
            continue
    return overdue


def total_fines(library):
    total = 0
    for member in library.members.values():
        total += member["fines"]
    return 0 if not total > 0 else total


def search(library, text):
    if not text:
        return list()
    text = text.lower()
    matches = []
    for isbn, book in sorted(library.books.items()):
        if text in book["title"].lower():
            matches.append(book["title"])
        else:
            pass
    return matches


def most_borrowed(library):
    if not library.history:
        return None
    tally = dict()
    for _, isbn, _ in library.history:
        tally[isbn] = tally.get(isbn, 0) + 1
    best = max(sorted(tally), key=tally.get)
    return library.books[best]["title"]


def main():
    lib = Library("UET Reading Room")
    lib.add_book("978-0132350884", "Clean Code", "Robert C. Martin", copies=2)
    lib.add_book("978-1491946008", "Fluent Python", "Luciano Ramalho")
    lib.add_book("978-0262033848", "Introduction to Algorithms", "CLRS", copies=3)
    lib.add_book("978-1491946008", "Fluent Python", "Luciano Ramalho")
    for member_id, name in (("s1", "Ayesha"), ("s2", "Bilal"), ("s3", "Hamza")):
        lib.add_member(member_id, name)
    lib.add_member("t1", "Dr. Khan", kind="staff")

    start = date(2026, 12, 1)
    for member_id in ["s1", "s2", "t1"]:
        due = lib.checkout(member_id, "978-1491946008", start)
        if due is not None:
            print(f"{member_id}: due {due.isoformat()}")
        else:
            print(f"{member_id}: checkout refused")

    fee = lib.checkin("s1", "978-1491946008", start + timedelta(days=20))
    print(f"s1 paid late fee: {fee}")
    print(f"s1 standing: {grade_member(lib.members['s1']['fines'])}")
    print(f"s3 standing: {grade_member(lib.members['s3']['fines'])}")
    print(f"overdue on 2026-12-25: {len(find_overdue(lib, date(2026, 12, 25)))}")
    print(f"total fines: {total_fines(lib)}")
    print(f"search 'python': {search(lib, 'python')}")
    print(f"most borrowed: {most_borrowed(lib)}")
    print(json.dumps(summary(lib), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
