from cmd2 import Cmd
from core.sql_detection import SQLDetection




class websploit_shell(Cmd):
    def __init__(self):
        super().__init__()
        self.prompt = "websploit> "
        self.intro = "Welcome to Websploit Shell. Type help or ? to list commands.\n"
    


    def do_sqli_enum(self, arg):
        """Perform SQL Injection Enumeration"""
        if isinstance(arg, (list, tuple)):
            arg = arg[0] if arg else ''
            print(f"DEBUG: normalized arg to {arg!r}")

        sql_detection = SQLDetection()
        sql_detection.request_and_enumeration(arg)

        