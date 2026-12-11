import sqlite3
import os
import pandas as pd


BASE_DIR = os.path.dirname(os.path.dirname(__file__))
DB_PATH = os.path.join(BASE_DIR, "database", "alerts.db")


def create_database():

    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            random_forest TEXT,
            attack_probability REAL,
            isolation_forest TEXT,
            threat_status TEXT,
            ai_explanation TEXT
        )
    """)

    conn.commit()
    conn.close()


if __name__ == "__main__":
    create_database()
    print("Alert database created successfully!")






def save_alert(random_forest, attack_probability,
               isolation_forest, threat_status, ai_explanation):

    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO alerts (
            random_forest,
            attack_probability,
            isolation_forest,
            threat_status,
            ai_explanation
        )
        VALUES (?, ?, ?, ?, ?)
    """, (
        random_forest,
        attack_probability,
        isolation_forest,
        threat_status,
        ai_explanation
    ))

    conn.commit()
    conn.close()


def get_alerts():

    conn = sqlite3.connect(DB_PATH)

    alerts = pd.read_sql_query(
        "SELECT * FROM alerts ORDER BY timestamp DESC",
        conn
    )

    conn.close()

    return alerts