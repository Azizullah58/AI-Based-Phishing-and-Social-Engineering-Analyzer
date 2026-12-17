from pathlib import Path
import sqlite3
import json
BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "database.db"
import sqlite3
import json


def init_db():
    conn = sqlite3.connect('database.db')
    cursor = conn.cursor()

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            type TEXT NOT NULL,
            input_data TEXT NOT NULL,
            prediction TEXT NOT NULL,
            risk_level TEXT NOT NULL,
            indicators TEXT,
            recommendations TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')

    conn.commit()
    conn.close()


def save_history(data_type, input_data, prediction, risk_level, indicators, recommendations):

    conn = sqlite3.connect('database.db')
    cursor = conn.cursor()

    cursor.execute('''
        INSERT INTO history
        (type, input_data, prediction, risk_level, indicators, recommendations)
        VALUES (?, ?, ?, ?, ?, ?)
    ''', (
        data_type,
        input_data,
        prediction,
        risk_level,
        json.dumps(indicators),
        json.dumps(recommendations)
    ))

    conn.commit()
    conn.close()

def get_history():
    
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM history ORDER BY id DESC")
    records = cursor.fetchall()

    conn.close()

    return records

def delete_history(record_id):
    
    conn = sqlite3.connect('database.db')
    cursor = conn.cursor()

    cursor.execute(
        "DELETE FROM history WHERE id = ?",
        (record_id,)
    )

    deleted = cursor.rowcount

    conn.commit()
    conn.close()

    return deleted

if __name__ == '__main__':
    init_db()
    print("Database created successfully!")

    conn = sqlite3.connect('database.db')
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM history")
    records = cursor.fetchall()

    print("\nSaved History Records:")

    for record in records:
        print(record)

    conn.close()
