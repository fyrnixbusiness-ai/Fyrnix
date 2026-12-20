import re

def detect_language(text):
    t = (text or "").lower()
    signals = {
        "Czech (estimated)": (" dobrý den", "děkuji", "prosím", "rezervace", "ubytování"),
        "Icelandic (estimated)": (" halló", "takk", "góðan dag", "ferð", "bókun"),
        "Spanish (estimated)": (" hola", "gracias", "por favor", "reserva", "disponibilidad"),
        "French (estimated)": (" bonjour", "merci", "s'il vous plaît", "réservation", "disponibilité"),
        "German (estimated)": (" guten tag", "danke", "bitte", "buchung", "verfügbarkeit"),
    }
    padded = " " + t
    for language, words in signals.items():
        if any(word in padded for word in words):
            return language
    if any(ch in t for ch in ("þ", "ð", "æ")):
        return "Icelandic (estimated)"
    return "English / unknown (estimated)"


def classify_enquiry(text):
    t = (text or "").lower()
    groups = {
        "Booking / availability": ("availability", "available", "book", "booking", "reservation"),
        "Tour information": ("tour", "excursion", "trip", "golden circle", "northern lights", "south coast"),
        "Pickup / transport": ("pickup", "pick-up", "transfer", "transport", "hotel"),
        "Changes / cancellation": ("cancel", "cancellation", "change", "refund", "reschedule"),
    }
    for label, words in groups.items():
        if any(word in t for word in words):
            return label
    return "Other"


def build_enquiry_brief(item):
    message = item["message"] or ""
    lower = message.lower()
    guests = re.search(r"\b(\d{1,2})\s+(?:people|persons|guests|travellers|travelers)\b", lower)
    if not guests:
        guests = re.search(r"\bfamily of (\d{1,2})\b", lower)
    adults = re.search(r"(\d+)\s+adults?", lower)
    children = re.search(r"(\d+)\s+children", lower)
    age_match = re.search(r"(?:aged?|ages?)\s*(\d{1,2}(?:\s*(?:and|,|&)\s*\d{1,2})*)", lower)
    ages = re.findall(r"\d{1,2}", age_match.group(1)) if age_match else []
    date_pair = re.search(r"\b(\d{1,2})\s+(?:or|and)\s+(\d{1,2})\s+([a-z]+)(?:\s+(\d{4}))?\b", lower)
    if date_pair:
        dates = [date_pair.group(1) + " or " + date_pair.group(2) + " " + date_pair.group(3) + ((" " + date_pair.group(4)) if date_pair.group(4) else "")]
    else:
        dates = re.findall(r"\b(?:\d{1,2}[./-]\d{1,2}(?:[./-]\d{2,4})?|\d{1,2}\s+[a-z]+(?:\s+\d{4})?)\b", lower)
    destinations = [d for d in ("Golden Circle", "Reykjavik", "South Coast", "Northern Lights") if d.lower() in lower]
    interests = [x for x in ("hotel pickup", "pickup", "lunch", "duration", "price", "availability", "accessibility") if x in lower]
    actions = []
    if any(w in lower for w in ("available", "availability", "book", "reservation")):
        actions.append("Check availability for the requested date(s); do not confirm until verified.")
    if any(w in lower for w in ("pickup", "hotel", "transfer")):
        actions.append("Confirm pickup coverage and exact pickup address.")
    if "lunch" in lower or "meal" in lower:
        actions.append("Confirm whether lunch is included and any dietary requirements.")
    if "duration" in lower or "long" in lower:
        actions.append("Confirm tour duration and itinerary.")
    if any(w in lower for w in ("price", "cost", "quote")):
        actions.append("Prepare a quote using current approved pricing only.")
    if not actions:
        actions.append("Review the request and identify the next customer-service action.")
    confirmed = []
    if guests: confirmed.append("Party size: " + guests.group(1))
    if adults: confirmed.append("Adults: " + adults.group(1))
    if children: confirmed.append("Children: " + children.group(1))
    if ages: confirmed.append("Children's ages: " + ", ".join(ages))
    if dates: confirmed.append("Date(s) mentioned: " + ", ".join(dates))
    if destinations: confirmed.append("Destination mentioned: " + ", ".join(destinations))
    if "hotel" in lower: confirmed.append("Accommodation / hotel pickup mentioned")
    verify = []
    if any(w in lower for w in ("available", "availability", "book", "reservation")): verify.append("Availability and booking status")
    if any(w in lower for w in ("pickup", "hotel", "transfer")): verify.append("Pickup availability and pickup point")
    if "lunch" in lower or "meal" in lower: verify.append("Lunch / meal inclusion")
    if "duration" in lower or "long" in lower: verify.append("Tour duration and itinerary")
    if any(w in lower for w in ("price", "cost", "quote")): verify.append("Current approved price / quote")
    missing = []
    if not dates:
        missing.append("Preferred travel date")
    if any(w in lower for w in ("pickup", "hotel")) and not re.search(r"\b(address|street|hotel name)\b", lower):
        missing.append("Exact hotel name / pickup address")
    if not guests and not adults and not re.search(r"\b(family|couple|group)\b", lower):
        missing.append("Number of guests")
    return {
        "guests": guests.group(1) if guests else (adults.group(1) + " adults" if adults else "Not stated"),
        "adults": adults.group(1) if adults else "Not stated",
        "children": children.group(1) if children else "Not stated",
        "ages": ", ".join(ages) if ages else "Not stated",
        "dates": ", ".join(dates) if dates else "Not stated",
        "destinations": ", ".join(destinations) if destinations else "Not clearly stated",
        "interests": ", ".join(interests) if interests else "Not clearly stated",
        "confirmed": confirmed,
        "verify": verify,
        "actions": actions,
        "missing": missing,
        "language": detect_language(message),
        "classification": "Rule-based extraction from the original message. Verify every detail before acting."
    }
