import hashlib
import sqlite3
import json
import datetime 

class SQLite:

  def __init__(self, db_name):
    self.db_name = db_name
    self.conn = None
    self.cursor = None
    #self.drop_tables()
    self.create_tables()
    #self.seeder_parkings()

  def connect(self):
    self.conn = sqlite3.connect(self.db_name)
    self.cursor = self.conn.cursor()

  def disconnect(self):
    if self.conn:
      self.conn.close()

  def drop_tables(self):
    self.connect()
    self.cursor.execute("DROP TABLE IF EXISTS users")
    self.cursor.execute("DROP TABLE IF EXISTS parkings")
    self.cursor.execute("DROP TABLE IF EXISTS reservations")
    self.disconnect()

  def create_tables(self):
    self.connect()

    self.cursor.execute('''CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      full_name TEXT UNIQUE NOT NULL,
      password TEXT NOT NULL,
      user_type TEXT NOT NULL,
      phone_number TEXT NOT NULL,
      car_plate TEXT NOT NULL,
      token TEXT NOT NULL,
      public_key TEXT DEFAULT NULL
  )''')
    self.cursor.execute('''CREATE TABLE IF NOT EXISTS parkings (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      number TEXT UNIQUE NOT NULL
  )''')
    self.cursor.execute('''
    CREATE TABLE IF NOT EXISTS reservations (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        parking_id INTEGER NOT NULL,
        user_id INTEGER NOT NULL,
        time TEXT NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users(id),
        FOREIGN KEY (parking_id) REFERENCES parkings(id)
    )
''')
    self.cursor.execute('''
    CREATE TABLE IF NOT EXISTS logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        operation_type TEXT NOT NULL,
        digital_signiture TEXT NOT NULL
    )
''')
    self.conn.commit()
    self.disconnect()

  def seeder_parkings(self):
    self.connect()
    try:
      self.cursor.executemany("INSERT INTO parkings (number) VALUES (?)",[(1,), (2,), (3,), (4,), (5,)]) 
      self.conn.commit()
      return "insert parkings successfully"
    except sqlite3.IntegrityError:
      return "Error in insert parkings"
    finally:
      self.disconnect()

  def insert_user(self,full_name,password,user_type,phone_number,car_plate):
    self.connect()
    try:
      self.cursor.execute("INSERT INTO users (full_name, password, user_type, phone_number, car_plate, token, public_key) VALUES (?, ?, ?, ?, ?, ?,?)", 
        (full_name, password, user_type, phone_number, car_plate, '#','#'))
      self.conn.commit()
      return "user create successfully"
    except sqlite3.IntegrityError:
      return "Error in create_user"
    finally:
      self.disconnect()

  def insert_log(self,user_id,operation_type,digital_signature):
    self.connect()
    try:
        self.cursor.execute("INSERT INTO logs (user_id, operation_type, digital_signiture) VALUES (?, ?, ?)", 
                            (user_id, operation_type, digital_signature))
        self.conn.commit()
        return "Log inserted successfully"
    except sqlite3.IntegrityError:
        return "Error inserting log"
    finally:
      self.disconnect()

  def get_user_password(self, user_id):
    self.connect()
    try:
      self.cursor.execute("SELECT password FROM users WHERE id=?", (user_id,))
      row = self.cursor.fetchone()
      if row:
        return row[0]
      return None
    except sqlite3.IntegrityError:
      return "Error in get_user_password"
    finally:
      self.disconnect()

  def update_user_token(self, user_id, token):
    self.connect()
    try:
      self.cursor.execute("UPDATE users SET token=? WHERE id=?", (token, user_id))
      self.conn.commit()
      return "edit_user_token successfully"
    except sqlite3.IntegrityError:
      return "Error in edit_user_token"
    finally:
      self.disconnect()

  def update_user_public_key(self, user_id, public_key):
    self.connect()
    try:
      self.cursor.execute("UPDATE users SET public_key=? WHERE id=?", (public_key, user_id))
      self.conn.commit()
      return "edit_user_public_key successfully"
    except sqlite3.IntegrityError:
      return "Error in edit_user_public_key"
    finally:
      self.disconnect()

  def get_all_users(self):
    self.connect()
    try:
      self.cursor.execute("SELECT * FROM users")
      return self.cursor.fetchall()
    except sqlite3.IntegrityError:
      return "Error in get_all_users"
    finally:
      self.disconnect()

  def get_all_logs(self):
    self.connect()
    try:
      self.cursor.execute("SELECT * FROM logs")
      return self.cursor.fetchall()
    except sqlite3.IntegrityError:
      return "Error in get_all_logs"
    finally:
      self.disconnect()

  def get_all_parkings(self):
    self.connect()
    try:
      self.cursor.execute("SELECT * FROM parkings")
      return self.cursor.fetchall()
    except sqlite3.IntegrityError:
      return "Error in get_all_parkings"
    finally:
      self.disconnect()

  def find_user_by_name(self, full_name):
    self.connect()
    try:
      self.cursor.execute("SELECT * FROM users WHERE full_name=?", (full_name,))
      return self.cursor.fetchone()
    except sqlite3.IntegrityError:
      return "Error in find_user by name"
    finally:
      self.disconnect()

  def find_user_by_id(self, id):
    self.connect()
    try:
      self.cursor.execute("SELECT * FROM users WHERE id=?", (id,))
      return self.cursor.fetchone()
    except sqlite3.IntegrityError:
      return "Error in find_user by id"
    finally:
      self.disconnect()

  def find_parking_by_number(self, number):
    self.connect()
    try:
      self.cursor.execute("SELECT * FROM parkings WHERE number=?", (number,))
      return self.cursor.fetchone()
    except sqlite3.IntegrityError:
      return "Error in find_parking by number"
    finally:
      self.disconnect()

  def get_user_type(self, user_id):
    self.connect()
    try:
      self.cursor.execute("SELECT user_type FROM users WHERE id=?", (user_id,))
      row = self.cursor.fetchone()
      if row:
        return row[0]
      return None
    except sqlite3.IntegrityError:
      return "Error in get_user_type"
    finally:
      self.disconnect()

  def find_reservation(self, parking_id, time):
    self.connect()
    try:
      self.cursor.execute("""
        SELECT * 
        FROM reservations 
        WHERE parking_id = ? 
          AND time = ? 
      """, (parking_id, time))
      return self.cursor.fetchone()
    except sqlite3.IntegrityError:
      return "Error in find_reservation"
    finally:
      self.disconnect()
  
  def create_reservation(self, user_id,parking_id,time):
    self.connect()
    try:
      self.cursor.execute("INSERT INTO reservations (user_id, parking_id, time) VALUES (?,?,?)", (user_id,parking_id,time))
      self.conn.commit()
      return "create reservation successfully"
    except sqlite3.IntegrityError:
      return "Error in create reservation"
    finally:
      self.disconnect()

  def get_user_from_token(self, token):
    self.connect()
    try:
      self.cursor.execute("SELECT * FROM users WHERE token=?", (token,))
      return self.cursor.fetchone()
    except sqlite3.Error as e:
        print(f"Error get_user_from_token")
        return None
    finally:
        self.disconnect()

  def get_all_reservations(self):
    self.connect()
    try:
      self.cursor.execute("SELECT * FROM reservations")
      return self.cursor.fetchall()
    except sqlite3.IntegrityError:
      return "Error in get_all_reservations"
    finally:
      self.disconnect()

