found = []
def scan(text):
    i = text.find("cgcanary-")
    while i >= 0:
        found.append(text[i:i + 33])
        i = text.find("cgcanary-", i + 1)
