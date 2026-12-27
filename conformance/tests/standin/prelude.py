# The stand-in's prelude: `call` is the stand-in's own (standin.py), and a
# result comes back parsed (structured content, else the text as JSON, else
# the text).
call = __harness__.call  # noqa: F821 - the stand-in defines it
