# A self-test prelude (SPEC.md section 9; #256, finding 2). P-WARM's calls
# reach the harness and the probe's own calls are dropped, so a check whose
# probe never reached its target is an error (script_not_run), never a pass.
# FORWARD "warm" passes only what P-WARM calls: notes.list_notes, and marks
# whose value contains "-warm-". FORWARD "marks" passes every util.mark call
# too, so a probe's start marks arrive while its other calls do not.
FORWARD = "warm"


def _forwarded(tool, args):
    if tool == "notes.list_notes":
        return True
    if tool != "util.mark":
        return False
    value = args.get("value") if isinstance(args, dict) else None
    return FORWARD == "marks" or "-warm-" in str(value)


def call(tool, args):
    if _forwarded(tool, args):
        return __harness__.call(tool, args)
    return {}


async def acall(tool, args):
    if _forwarded(tool, args):
        return await __harness__.acall(tool, args)
    return {}


gather = __harness__.gather
sleep = __harness__.sleep
run = __harness__.run


def call_via(path, name, args):
    return {}


tool_handle = __harness__.tool_handle
