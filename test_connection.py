
from database import get_connection

try:
    connection = get_connection()

    print("Database connected successfully!")

    cursor = connection.cursor()
    cursor.execute("SELECT VERSION(), @@port")

    result = cursor.fetchone()

    print("Database Version:", result[0])
    print("Database Port:", result[1])

    cursor.close()
    connection.close()

except Exception as e:
    print("Database connection failed!")
    print("Error:", e)

