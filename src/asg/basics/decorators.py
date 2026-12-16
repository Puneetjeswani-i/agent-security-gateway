"""Decorators: a function that wraps another function.

Java: Spring gives you @Transactional or @Timed via proxies (AOP).
Python: you write the wrapper yourself. FastAPI's @app.get("/x") is one of these.
"""

import functools
from collections.abc import Callable


def audit(log: list[str]) -> Callable[[Callable[..., object]], Callable[..., object]]:
    """Decorator factory: @audit(log) records every call, like an AOP @Around advice."""

    def decorator(func: Callable[..., object]) -> Callable[..., object]:
        @functools.wraps(func)  # keeps the original name and docstring
        def wrapper(*args: object, **kwargs: object) -> object:
            log.append(f"call {func.__name__}")
            result = func(*args, **kwargs)
            log.append(f"done {func.__name__}")
            return result

        return wrapper

    return decorator


def require_role(role: str) -> Callable[[Callable[..., str]], Callable[..., str]]:
    """Like @PreAuthorize("hasRole('ADMIN')"): reject the call before it runs."""

    def decorator(func: Callable[..., str]) -> Callable[..., str]:
        @functools.wraps(func)
        def wrapper(user_roles: set[str], *args: object, **kwargs: object) -> str:
            if role not in user_roles:
                raise PermissionError(f"needs role {role}")
            return func(user_roles, *args, **kwargs)

        return wrapper

    return decorator
