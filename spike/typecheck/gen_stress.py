"""Writes the stress inputs: long operator, unary, attribute, subscript and
call chains, each one script, with the corpus's module stubs."""
import json
import sys

out = sys.argv[1] if len(sys.argv) > 1 else "."
modules = json.load(open(f"{out}/corpus.json"))["modules"]
shapes = {
    "chain": lambda n: "x = 1" + " + 1" * n + "\n",
    "unary": lambda n: "x = " + "-" * n + "1\n",
    "dots": lambda n: "x = a" + ".b" * n + "\n",
    "subs": lambda n: "x = a" + "[0]" * n + "\n",
    "calls": lambda n: "x = f" + "(1)" * n + "\n",
}
for name, make in shapes.items():
    for n in (250, 500, 1000, 2000, 3000, 5000, 10000, 20000):
        with open(f"{out}/{name}{n}.json", "w") as f:
            json.dump({"scripts": [make(n)], "modules": modules}, f)
