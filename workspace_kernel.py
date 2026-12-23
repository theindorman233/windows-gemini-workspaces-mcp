"""Standard-library worker launched by the selected project interpreter."""

import ast
import json
import os
import sys
import traceback
import types


def main():
    # Keep the control channel separate from input() and child process stdin.
    requests = os.fdopen(os.dup(0), "rb")
    with open(os.devnull, "rb") as empty:
        os.dup2(empty.fileno(), 0)
    output = os.dup(1)
    cwd = os.getcwd()
    sys.path.insert(0, cwd)
    module = types.ModuleType("__main__")
    sys.modules["__main__"] = module
    namespace = module.__dict__
    stdout, stderr = sys.stdout, sys.stderr
    for raw in requests:
        request = json.loads(raw)
        filename = "<cell-{}>".format(request["number"])
        status = "completed"
        try:
            os.chdir(cwd)
            tree = ast.parse(request["code"], filename)
            last = tree.body.pop() if tree.body and isinstance(tree.body[-1], ast.Expr) else None
            exec(compile(tree, filename, "exec"), namespace)
            if last is not None:
                value = eval(compile(ast.Expression(last.value), filename, "eval"), namespace)
                if value is not None:
                    namespace["_"] = value
                    print(repr(value))
                del value
        except BaseException:
            status = "error"
            traceback.print_exc(limit=12, file=stderr)
        finally:
            sys.stdout, sys.stderr = stdout, stderr
        os.write(output, ("\n" + request["marker"] + ":" + status + "\n").encode("ascii"))


if __name__ == "__main__":
    main()
