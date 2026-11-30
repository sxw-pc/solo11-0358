"""Input bounds and explicit business refusals."""
import re


class Rejected(Exception):
    def __init__(self, code, **detail):
        super().__init__(code)
        self.result = {'status': 'rejected', 'code': code, **detail}


def require(condition, code, **detail):
    if not condition:
        raise Rejected(code, **detail)


def ident(value):
    require(isinstance(value, str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:/-]{0,95}', value),
            'invalid_identifier', value=value)
    return value


def path(value):
    require(isinstance(value, str) and 0 < len(value) <= 512 and '\x00' not in value,
            'invalid_path', value=value)
    return value


def integer(value, low=0, high=2**53 - 1):
    require(type(value) is int and low <= value <= high, 'invalid_integer', low=low, high=high)
    return value


def choice(value, *allowed):
    require(value in allowed, 'invalid_choice', allowed=allowed)
    return value


def fields(request, *keys):
    require(isinstance(request, dict) and set(request) == set(keys), 'invalid_fields', expected=keys)
    return tuple(request[key] for key in keys)


def rows(db, sql, args=()):
    return [dict(row) for row in db.execute(sql, args)]


def one(db, sql, args, missing):
    result = db.execute(sql, args).fetchone()
    require(result is not None, missing)
    return result


def principal(actor, expected):
    ident(actor)
    require(actor == expected, 'unauthorized', required=expected)


def result(status, **parts):
    return {'status': status, **parts}
