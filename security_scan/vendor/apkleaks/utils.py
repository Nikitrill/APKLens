#!/usr/bin/env python3
import os
import re
import sys
from .colors import color as col

class util:
	@staticmethod
	def write(message, color):
		sys.stdout.write("%s%s%s" % (color, message, col.ENDC))

	@staticmethod
	def writeln(message, color):
		util.write(message + "\n", color)

	@staticmethod
	def finder(pattern, path, on_match=None):
		matcher = re.compile(pattern)
		found = []
		for fp, _, files in os.walk(path):
			for fn in files:
				filepath = os.path.join(fp, fn)
				with open(filepath) as handle:
					try:
						for number, line in enumerate(handle.readlines(), 1):
							mo = matcher.search(line)
							if mo:
								found.append(mo.group())
								if on_match is not None:
									on_match(mo.group(), filepath, number)
					except Exception:
						pass
		return sorted(list(set(found)))
