import re

def valid(name):
    return bool(re.fullmatch(r'lib[\w.+]+[.]so',name))
