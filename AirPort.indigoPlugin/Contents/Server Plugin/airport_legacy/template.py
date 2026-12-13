"""A neutral Graphite (firmware 3.84) configuration block, used to write Graphite files for other units' settings.
Made from a captured block with every personal setting cleared (names, addresses, WEP keys, access list,
port mappings, communities, modem/PPPoE accounts)."""
import base64, zlib

BLOCK = zlib.decompress(base64.b64decode(
    'eNrt3E1OwkAYBuBv2lJQ0KBxreNWE1IQSdj5tzAxUYx/uANDQxsNNaWo7GriETyASy9g4hFcegAvoJfAImlkJkrUQETzPl/a5KUdmMJMOyue71ZpjFad06ZrVy2Pp/P5NPcst8EzhmHwoyZfcxpVvlF2T3i5VuG7lsm3LNvhO17ZM/lezT4z3brtNVPKtc81KvCIQkOPUYK0rqySQiVNobDYDdu+VJjKNBZhOot+9/1jRFcJtfuVSY2mxR7oY925NSP3UDQ/IuY5KS/bYnYLYnZcMXtczJumdPy8d/vjIf+FJ6Q8K+V0fz9uSYw3ETHHh+8LMszcZaxwYGSzi7md9XyW7y+kcpmPzky2d8GceKvuOTMX64zTzubTffw+XlSKwfwvvbTrfSQnw1He2bdaA7mkZdstOK7HV8p18+3+ZDs1+lN8qSpSkf8YfaCnyOB6MCrcFwEAYJBr0f7W/7limV7T+/A8HyWmBJu01BlPfqEd+3zlwoLjI9H28fC8i+kLmgpSuOLp3R4AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAH7g9//RQhXj7eErKEdaqg=='))
