from collections import namedtuple

# One line in the report. status is one of: pass, warn, fail, skip.
Check = namedtuple("Check", "name status detail")
