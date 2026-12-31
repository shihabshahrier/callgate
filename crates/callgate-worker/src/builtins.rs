//! The built-ins of Python that Monty does not have (EXE-004, #739), so a
//! script that uses one is told that, and not to look for a tool.

/// The names of the `builtins` module of CPython 3.14, with what `site` adds
/// to it, that a script does not find in Monty 1.7.0: no name that begins
/// with `_`, but for `__import__`. In order, for the search of
/// [`is_missing`]. `exe_004_a_builtin_this_python_lacks_is_said_to_be_one`
/// (callgate-cli) reads this list from here and holds it against the worker
/// both ways, so a name a later Monty adds fails that row until it is taken
/// out here.
const MISSING_BUILTINS: &[&str] = &[
    "BaseExceptionGroup",
    "BlockingIOError",
    "BrokenPipeError",
    "BufferError",
    "BytesWarning",
    "ChildProcessError",
    "ConnectionAbortedError",
    "ConnectionError",
    "ConnectionRefusedError",
    "ConnectionResetError",
    "DeprecationWarning",
    "EOFError",
    "EncodingWarning",
    "EnvironmentError",
    "ExceptionGroup",
    "FloatingPointError",
    "FutureWarning",
    "GeneratorExit",
    "IOError",
    "ImportWarning",
    "IndentationError",
    "InterruptedError",
    "PendingDeprecationWarning",
    "ProcessLookupError",
    "PythonFinalizationError",
    "ReferenceError",
    "ResourceWarning",
    "RuntimeWarning",
    "StopAsyncIteration",
    "SyntaxWarning",
    "SystemError",
    "TabError",
    "UnicodeError",
    "UnicodeTranslateError",
    "UnicodeWarning",
    "UserWarning",
    "Warning",
    "__import__",
    "aiter",
    "anext",
    "ascii",
    "breakpoint",
    "bytearray",
    "callable",
    "classmethod",
    "compile",
    "copyright",
    "credits",
    "delattr",
    "dir",
    "exit",
    "globals",
    "help",
    "input",
    "license",
    "memoryview",
    "quit",
    "staticmethod",
    "super",
    "vars",
];

/// What a script that uses a missing built-in is told of its name.
pub(crate) const NOT_HERE: &str = "a built-in of Python that this Python does not have";

/// Whether `name` is a built-in of Python that Monty does not have.
pub(crate) fn is_missing(name: &str) -> bool {
    MISSING_BUILTINS.binary_search(&name).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The search needs the list in order, and every name in it is found.
    #[test]
    fn exe_004_the_missing_builtins_are_in_order() {
        assert!(MISSING_BUILTINS.is_sorted_by(|one, next| one < next));
        assert!(MISSING_BUILTINS.iter().all(|name| is_missing(name)));
        for name in ["print", "Super", "ping", ""] {
            assert!(!is_missing(name), "{name:?}");
        }
    }
}
