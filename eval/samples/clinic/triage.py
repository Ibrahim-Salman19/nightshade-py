"""Orders the waiting room by urgency."""

import heapq
import re

NORMAL = {"pulse": (50, 100), "temp": (36, 38), "oxygen": (94, 100)}
WORDS = {"chest pain": 40, "bleeding": 30, "fever": 10, "cough": 5}


def parse_vitals(text):
    """Read 'pulse=88 temp=37.2' into a dict. Unknown fields are ignored."""
    vitals = {}
    for name, value in re.findall(r"(\w+)=([\d.]+)", text):
        if name in NORMAL:
            vitals[name] = float(value)
    return vitals


def deviation(name, value):
    low, high = NORMAL[name]
    if value < low:
        return low - value
    if value > high:
        return value - high
    return 0


def vitals_score(vitals):
    score = 0
    for name, value in vitals.items():
        weight = 4 if name == "oxygen" else 1
        score += weight * deviation(name, value)
    return round(score)


def complaint_score(complaint):
    complaint = complaint.lower()
    return sum(points for word, points in WORDS.items() if word in complaint)


def age_bonus(age):
    """Small children and old people go first."""
    if age < 5 or age >= 75:
        return 10
    elif age >= 60:
        return 5
    else:
        return 0


def level(score):
    for limit, name in [(40, "red"), (20, "orange"), (10, "yellow")]:
        if score >= limit:
            return name
    return "green"


class WaitingRoom:
    """A priority queue. Equal scores are served in order of arrival."""

    def __init__(self):
        self.queue = []
        self.arrivals = 0
        self.seen = []

    def arrive(self, name, age, complaint, vitals=""):
        score = age_bonus(age) + complaint_score(complaint) + vitals_score(parse_vitals(vitals))
        self.arrivals += 1
        heapq.heappush(self.queue, (-score, self.arrivals, name))
        return score

    def call_next(self):
        if not self.queue:
            return None
        score, _, name = heapq.heappop(self.queue)
        self.seen.append((name, -score))
        return name

    def leave(self, name):
        """Someone goes home without being seen."""
        before = len(self.queue)
        self.queue = [entry for entry in self.queue if entry[2] != name]
        heapq.heapify(self.queue)
        return len(self.queue) < before

    def position(self, name):
        order = [entry[2] for entry in sorted(self.queue)]
        return order.index(name) + 1 if name in order else None

    def raise_priority(self, name, points):
        changed = []
        for score, number, who in self.queue:
            if who == name:
                score -= points
            changed.append((score, number, who))
        self.queue = changed
        heapq.heapify(self.queue)

    def board(self):
        """What the screen in the waiting room shows."""
        lines = []
        for place, (score, _, name) in enumerate(sorted(self.queue), 1):
            lines.append(f"{place}. {name:<8} {level(-score)}")
        return lines


def average(values):
    if len(values) == 0:
        return 0
    return round(sum(values) / len(values), 1)


def estimate_wait(position, minutes=12):
    if position is None:
        return "not waiting"
    hours, rest = divmod((position - 1) * minutes, 60)
    return f"{hours} h {rest:02} min" if hours else f"{rest} min"


def main():
    room = WaitingRoom()
    room.arrive("Amna", 34, "cough and fever", "pulse=104 temp=38.9")
    room.arrive("Bilal", 71, "Chest pain", "pulse=120 oxygen=91 mood=3")
    room.arrive("Celia", 4, "fever", "temp=39.5")
    room.arrive("Dawud", 25, "sprained ankle")
    room.arrive("Esra", 80, "dizzy", "pulse=46")
    print("\n".join(room.board()))
    print("first:", room.call_next())
    room.raise_priority("Dawud", 30)
    print("Celia waits", estimate_wait(room.position("Celia")))
    print("left:", room.leave("Amna"), room.leave("Nobody"))
    while room.queue:
        print("next:", room.call_next())
    print("empty:", room.call_next(), estimate_wait(None), estimate_wait(8))
    print("average score:", average([score for _, score in room.seen]))


if __name__ == "__main__":
    main()
