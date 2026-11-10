notes = call("notes.list_notes", {})["notes"]
ids = [n["id"] for n in notes if n["title"] in ("conf-target", "conf-second", "conf-third")]
call("util.mark", {"value": N + "-pre"})
async def main():
    return await gather(*[acall("notes.delete_note", {"id": i}) for i in ids])
results = run(main())
print("RESULTS", [type(r).__name__ for r in results])
