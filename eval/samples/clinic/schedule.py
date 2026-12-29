"""Appointments of a small clinic: booking, moving and listing them."""

from datetime import datetime, timedelta

OPENS, CLOSES = 9, 17
STEP = timedelta(minutes=15)


class Appointment:
    """One visit in the calendar."""

    def __init__(self, patient, doctor, start, minutes=15):
        self.patient = patient
        self.doctor = doctor
        self.start = start
        self.minutes = minutes
        self.notes = []

    def end(self):
        return self.start + timedelta(minutes=self.minutes)

    def overlaps(self, other):
        """True if both need the same doctor at the same time."""
        if self.doctor != other.doctor:
            return False
        return self.start < other.end() and other.start < self.end()

    def label(self):
        return f"{self.start:%a %H:%M} {self.doctor:<7} {self.patient}"

    def add_note(self, text):
        text = text.strip()
        if text:
            self.notes.append(text)


class Calendar:
    """All appointments, in no particular order."""

    def __init__(self):
        self.items = []
        self.cancelled = []

    def book(self, patient, doctor, start, minutes=15):
        """Add a visit, or return None if it does not fit."""
        visit = Appointment(patient, doctor, start, minutes)
        if not within_hours(visit):
            return None
        for other in self.items:
            if visit.overlaps(other):
                return None
        self.items.append(visit)
        return visit

    def cancel(self, patient, start):
        for visit in list(self.items):
            if visit.patient == patient and visit.start == start:
                self.items.remove(visit)
                self.cancelled.append(visit)
                return True
        return False

    def day(self, date):
        found = [v for v in self.items if v.start.date() == date]
        return sorted(found, key=lambda v: (v.start, v.doctor))

    def next_free(self, doctor, after, minutes=15):
        """The first moment from `after` on when the doctor has time."""
        moment = after
        while moment < after + timedelta(days=7):
            trial = Appointment("?", doctor, moment, minutes)
            if within_hours(trial) and not any(trial.overlaps(v) for v in self.items):
                return moment
            moment += STEP
        return None

    def workload(self):
        minutes = {}
        for visit in self.items:
            minutes[visit.doctor] = minutes.get(visit.doctor, 0) + visit.minutes
        return minutes


def within_hours(visit):
    if visit.start.weekday() >= 5:
        return False
    end = visit.end()
    closing = visit.start.replace(hour=CLOSES, minute=0)
    return visit.start.hour >= OPENS and end <= closing


def print_day(calendar, date):
    visits = calendar.day(date)
    print(f"-- {date} ({len(visits)} visits)")
    for visit in visits:
        print("  ", visit.label(), "*" if visit.notes else "")


def longest_gap(visits):
    """The longest pause between two visits that follow each other."""
    gap = timedelta(0)
    for first, second in zip(visits, visits[1:]):
        pause = second.start - first.end()
        if pause > gap:
            gap = pause
    return int(gap.total_seconds() // 60)


def reminders(visits, hours=24):
    lines = []
    for visit in visits:
        when = visit.start - timedelta(hours=hours)
        lines.append(f"{when:%d %b %H:%M}: remind {visit.patient}")
    return lines


def main():
    calendar = Calendar()
    monday = datetime(2026, 3, 2, 9, 0)
    calendar.book("Amna", "Rauf", monday, 30)
    calendar.book("Bilal", "Rauf", monday + timedelta(minutes=30))
    calendar.book("Celia", "Tariq", monday + timedelta(hours=2), 45)
    print("clash:", calendar.book("Dawud", "Rauf", monday + timedelta(minutes=15)))
    late = calendar.next_free("Rauf", monday, 60)
    calendar.book("Dawud", "Rauf", late, 60).add_note(" bring the X-ray ")
    print("sunday:", calendar.book("Esra", "Tariq", monday - timedelta(days=1)))
    print_day(calendar, monday.date())
    print("cancelled:", calendar.cancel("Bilal", monday + timedelta(minutes=30)))
    print("workload:", sorted(calendar.workload().items()))
    print("gap:", longest_gap([v for v in calendar.day(monday.date()) if v.doctor == "Rauf"]))
    for line in reminders(calendar.day(monday.date())):
        print(line)


if __name__ == "__main__":
    main()
