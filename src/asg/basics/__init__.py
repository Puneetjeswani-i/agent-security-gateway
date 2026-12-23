"""Java-to-Python notes, one idea per file. Read them in this order:

1. type_hints.py     - static types without `javac`
2. models.py         - dataclass (a record) vs Pydantic model (a validated DTO)
3. errors.py         - exceptions without checked exceptions
4. comprehensions.py - Streams API in one line
5. concurrency.py    - async/await vs threads
6. decorators.py     - Spring-style annotations you write yourself
7. pitfalls.py       - the mutable default argument trap
8. context_managers.py - `with` / `async with` vs try-with-resources (M4)
9. match_statement.py  - `match` vs Java's `switch` (M6)
"""
