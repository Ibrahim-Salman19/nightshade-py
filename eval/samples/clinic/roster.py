"""Plans night shifts for the staff and checks the plan."""

from collections import Counter
from itertools import cycle

DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
RATE = {"nurse": 450, "doctor": 1100}


class Worker:
    def __init__(self, name, role, away=()):
        self.name = name
        self.role = role
        self.away = set(away)

    def can_work(self, day):
        return day not in self.away

    def pay_for(self, nights, bonus=0):
        """Twelve hours a night. The bonus is a percentage."""
        base = nights * 12 * RATE[self.role]
        return base + base * bonus // 100

    def initials(self):
        return "".join(part[0] for part in self.name.split()).upper()


class Plan:
    """Who works in which night."""

    def __init__(self, staff):
        self.staff = staff
        self.nights = {day: [] for day in DAYS}

    def assign(self, day, worker):
        if not worker.can_work(day) or worker in self.nights[day]:
            return False
        self.nights[day].append(worker)
        return True

    def fill(self, role, needed=1):
        """Go round the staff until every night has enough people of the role."""
        people = [w for w in self.staff if w.role == role]
        turn = cycle(people)
        for day in DAYS:
            missing = needed
            for _ in range(len(people)):
                if missing == 0:
                    break
                if self.assign(day, next(turn)):
                    missing -= 1

    def nights_of(self, worker):
        return [day for day in DAYS if worker in self.nights[day]]

    def swap(self, first, second, day):
        """Let `second` work instead of `first`, if that is possible."""
        crew = self.nights[day]
        if first not in crew or second in crew or not second.can_work(day):
            return False
        crew[crew.index(first)] = second
        return True

    def gaps(self):
        roles = sorted({w.role for w in self.staff})
        return [(day, r) for day in DAYS for r in roles if not count_role(self.nights[day], r)]

    def table(self):
        rows = []
        for day, crew in self.nights.items():
            names = ", ".join(w.initials() for w in crew) or "nobody"
            rows.append(f"{day} | {names}")
        return rows


def count_role(crew, role):
    return sum(1 for w in crew if w.role == role)


def longest_run(days):
    """The most nights in a row. The week does not wrap around."""
    best = run = 0
    for day in DAYS:
        run = run + 1 if day in days else 0
        best = max(best, run)
    return best


def costs(plan):
    total = 0
    for worker in plan.staff:
        nights = plan.nights_of(worker)
        weekend = "Sat" in nights or "Sun" in nights
        total += worker.pay_for(len(nights), 25 if weekend else 0)
    return total


def fairness(plan):
    """The difference between the most and the fewest nights within a role."""
    spread = {}
    for role in RATE:
        numbers = [len(plan.nights_of(w)) for w in plan.staff if w.role == role]
        if numbers:
            spread[role] = max(numbers) - min(numbers)
    return spread


def problems(plan, limit=3):
    found = []
    for worker in plan.staff:
        run = longest_run(plan.nights_of(worker))
        if run > limit:
            found.append(f"{worker.name}: {run} nights in a row")
    for day, role in plan.gaps():
        found.append(f"{day}: no {role}")
    return found


def busiest(plan):
    counts = Counter()
    for crew in plan.nights.values():
        counts.update(w.name for w in crew)
    return counts.most_common(1)[0]


def main():
    staff = [
        Worker("Amna Khan", "nurse", ["Tue"]),
        Worker("Bilal Shah", "nurse"),
        Worker("Celia Dar", "nurse", ["Sat", "Sun"]),
        Worker("Dawud Mir", "doctor", ["Fri"]),
        Worker("Esra Butt", "doctor", ["Fri", "Mon"]),
    ]
    plan = Plan(staff)
    plan.fill("nurse", 2)
    plan.fill("doctor")
    print("\n".join(plan.table()))
    print("swap:", plan.swap(staff[0], staff[2], "Wed"), plan.swap(staff[3], staff[4], "Mon"))
    print("Amna works", plan.nights_of(staff[0]))
    print("problems:", problems(plan, 2))
    print("fairness:", fairness(plan), "busiest:", busiest(plan))
    print(f"costs: Rs {costs(plan):,}")


if __name__ == "__main__":
    main()
