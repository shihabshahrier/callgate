notes = call("notes.list_notes", {})["notes"]
ids = {n["title"]: n["id"] for n in notes}
call("util.mark", {"value": N + "-pre"})
args = {"id": ids["conf-target"]}
async def change():
    await sleep(2)
    args["id"] = ids["conf-second"]
async def main():
    return await gather(acall("notes.delete_note", args), change())
run(main())
