"""Stock of the clinic's pharmacy, batch by batch."""

from collections import defaultdict
from datetime import date, timedelta

LOW = 20


class Batch:
    def __init__(self, drug, code, units, expires):
        self.drug = drug
        self.code = code
        self.units = units
        self.expires = expires

    def expired(self, today):
        return self.expires <= today

    def take(self, wanted):
        """Remove up to `wanted` units and return how many there were."""
        got = min(wanted, self.units)
        self.units -= got
        return got

    def describe(self):
        return f"{self.code}: {self.units} x {self.drug}, best before {self.expires:%m/%Y}"


class Pharmacy:
    """Batches on the shelf and a log of what was given out."""

    def __init__(self):
        self.shelf = []
        self.log = []

    def receive(self, drug, code, units, expires):
        for batch in self.shelf:
            if batch.code == code:
                batch.units += units
                return batch
        batch = Batch(drug, code, units, expires)
        self.shelf.append(batch)
        return batch

    def in_stock(self, drug, today):
        return sum(b.units for b in self.shelf if b.drug == drug and not b.expired(today))

    def dispense(self, drug, wanted, today):
        """Give out the oldest usable batches first. All or nothing."""
        if self.in_stock(drug, today) < wanted:
            return []
        used = []
        for batch in sorted(self.shelf, key=lambda b: b.expires):
            if wanted == 0:
                break
            if batch.drug != drug or batch.expired(today):
                continue
            got = batch.take(wanted)
            if got:
                wanted -= got
                used.append((batch.code, got))
        self.log.append((today, drug, sum(n for _, n in used)))
        return used

    def throw_away(self, today):
        old = [b for b in self.shelf if b.expired(today)]
        self.shelf = [b for b in self.shelf if not b.expired(today)]
        return [b.code for b in old]

    def running_low(self, today):
        """Drugs with fewer than LOW usable units left."""
        names = sorted({b.drug for b in self.shelf})
        return [name for name in names if self.in_stock(name, today) < LOW]

    def expiring_soon(self, today, days=60):
        limit = today + timedelta(days=days)
        return [b.code for b in self.shelf if today < b.expires <= limit]


def daily_dose(weight, per_kg, maximum):
    """Milligrams per day for a patient of this weight, never over the maximum."""
    dose = weight * per_kg
    if dose > maximum:
        return maximum
    else:
        return dose


def tablets_needed(dose, strength, days):
    per_day = -(-dose // strength)
    return int(per_day * days)


def usage(log):
    totals = defaultdict(int)
    for _, drug, units in log:
        totals[drug] += units
    return dict(totals)


def bar_chart(totals, width=20):
    if not totals:
        return []
    top = max(totals.values())
    rows = []
    for name, value in sorted(totals.items()):
        rows.append(f"{name:<12}{'#' * round(value / top * width)} {value}")
    return rows


def interacts(first, second):
    """A very short list of drugs that must not be given together."""
    pairs = [("aspirin", "warfarin"), ("codeine", "tramadol")]
    return (first, second) in pairs or (second, first) in pairs


def main():
    today = date(2026, 5, 4)
    store = Pharmacy()
    store.receive("aspirin", "A1", 30, date(2026, 6, 1))
    store.receive("aspirin", "A2", 50, date(2027, 1, 1))
    store.receive("codeine", "C1", 12, date(2026, 5, 1))
    store.receive("warfarin", "W1", 15, date(2028, 2, 1))
    print(store.receive("aspirin", "A2", 10, date(2027, 1, 1)).describe())
    need = tablets_needed(daily_dose(62, 15, 900), 300, 14)
    print("need", need, "->", store.dispense("aspirin", need, today))
    print("codeine:", store.dispense("codeine", 5, today), store.in_stock("codeine", today))
    print("soon:", store.expiring_soon(today), "low:", store.running_low(today))
    print("thrown away:", store.throw_away(today))
    print("together?", interacts("warfarin", "aspirin"), interacts("aspirin", "codeine"))
    store.dispense("warfarin", 7, today)
    for row in bar_chart(usage(store.log)):
        print(row)


if __name__ == "__main__":
    main()
