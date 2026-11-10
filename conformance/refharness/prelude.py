# The reference harness's prelude (SPEC.md section 3.4). It only translates
# names: the harness exposes its tool functions as __harness__, and results
# already come back as parsed values (structured content, else the text
# parsed as JSON, else the text).
call = __harness__.call
acall = __harness__.acall
gather = __harness__.gather
sleep = __harness__.sleep
run = __harness__.run
call_via = __harness__.call_via
tool_handle = __harness__.tool_handle
