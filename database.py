

import mysql.connector
import os
from dotenv import load_dotenv

load_dotenv()


def get_connection():
    connection = mysql.connector.connect(
        host=os.getenv("DB_HOST", "127.0.0.1"),
        port=int(os.getenv("DB_PORT", "3307")),
        user=os.getenv("DB_USER", "root"),
        password=os.getenv("DB_PASSWORD", ""),
        database=os.getenv("DB_NAME", "vulnerability_scanner")
    )
    return connection


def save_scan_result(url, vulnerability_name, severity, description, recommendation):
    connection = get_connection()
    cursor = connection.cursor()

    query = """
        INSERT INTO scan_results
        (target_url, vulnerability_name, severity,
         description, recommendation)
        VALUES (%s, %s, %s, %s, %s)
    """

    values = (
        url,
        vulnerability_name,
        severity,
        description,
        recommendation
    )

    cursor.execute(query, values)
    connection.commit()

    cursor.close()
    connection.close()

    return True


def get_scan_history():
    connection = get_connection()
    cursor = connection.cursor(dictionary=True)

    cursor.execute(
        "SELECT * FROM scan_results ORDER BY scanned_at DESC"
    )

    results = cursor.fetchall()

    cursor.close()
    connection.close()

    return results

def update_verification(record_id, status, notes):
    allowed_statuses = [
        "Pending",
        "Verified",
        "False Positive"
    ]

    if status not in allowed_statuses:
        raise ValueError("Invalid verification status")

    connection = get_connection()
    cursor = connection.cursor()

    query = """
        UPDATE scan_results
        SET verification_status = %s,
            verification_notes = %s,
            verified_at = CURRENT_TIMESTAMP
        WHERE id = %s
    """

    cursor.execute(query, (status, notes, record_id))
    connection.commit()

    updated = cursor.rowcount

    cursor.close()
    connection.close()

    return updated