import os
import mysql.connector
from dotenv import load_dotenv
from mysql.connector import Error

# Load environment variables from .env file
load_dotenv()

def get_db():
    """Establish and return a MySQL database connection."""
    try:
        return mysql.connector.connect(
        host="127.0.0.1",
        user="root",
        password="root",   # since you confirmed this works
        database="recon",  # make sure this DB exists
        auth_plugin="caching_sha2_password"
    )
    except Error as e:
        print(f"[DB ERROR] Could not connect: {e}")
        raise

def init_db():
    """Initialize database tables if they do not exist."""
    cnx = get_db()
    cur = cnx.cursor()

    # Users table
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INT AUTO_INCREMENT PRIMARY KEY,
            email VARCHAR(255) UNIQUE NOT NULL,
            password_hash VARCHAR(255) NOT NULL,
            created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # Scans table
    cur.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INT AUTO_INCREMENT PRIMARY KEY,
            user_id INT NOT NULL,
            target VARCHAR(255) NOT NULL,
            options JSON NOT NULL,
            created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
            INDEX(user_id)
        )
    """)

    # Results table
    cur.execute("""
        CREATE TABLE IF NOT EXISTS results (
            id INT AUTO_INCREMENT PRIMARY KEY,
            scan_id INT NOT NULL,
            type VARCHAR(64) NOT NULL,
            json_data JSON NOT NULL,
            created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
            INDEX(scan_id)
        )
    """)

    # OTP codes table
    cur.execute("""
        CREATE TABLE IF NOT EXISTS otp_codes (
            id INT AUTO_INCREMENT PRIMARY KEY,
            user_id INT NOT NULL,
            email VARCHAR(255) NOT NULL,
            otp VARCHAR(16) NOT NULL,
            created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
            used TINYINT(1) NOT NULL DEFAULT 0
        )
    """)

    cnx.commit()
    cur.close()
    cnx.close()
    print("[DB] Tables initialized successfully.")
