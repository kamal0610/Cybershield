import sqlite3

conn = sqlite3.connect('cybershield.db')

cursor = conn.cursor()

cursor.execute("""
CREATE TABLE IF NOT EXISTS scans(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    url TEXT,
    score INTEGER,
    result TEXT
)
""")

conn.commit()
conn.close()

print("Database Created Successfully")