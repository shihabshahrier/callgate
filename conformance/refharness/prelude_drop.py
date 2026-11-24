# A broken prelude for the self-test (SPEC.md section 9): it drops every
# call instead of making it, so P-WARM's mark never arrives and the check
# is an adapter error.
def call(tool, args):
    return {}


async def acall(tool, args):
    return {}


gather = __harness__.gather
sleep = __harness__.sleep
run = __harness__.run


def call_via(path, name, args):
    return {}


tool_handle = __harness__.tool_handle
