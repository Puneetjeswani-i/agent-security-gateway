"""M3: three small demo MCP servers that play the "victim's" tools.

bank.py  get_balance, transfer_money  (port 9001)
mail.py  read_inbox, send_email       (port 9002)
web.py   fetch_page                   (port 9003)

All state lives in plain lists and dicts in memory, so a test or the red-team
runner can wipe it with reset() before each run (like @BeforeEach).
Nothing here touches a real bank, inbox or website.
"""
