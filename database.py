from pymongo import MongoClient
from config import MONGO_URI, DB_NAME

# client = MongoClient("mongodb://localhost:27017", serverSelectionTimeoutMS=5000, connect=False)
client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=5000, connect=False)
db = client[DB_NAME]
users_collection = db["users"]


def initialize_database():
    # Verify that MongoDB is reachable when FastAPI starts.
    client.admin.command("ping")
    # Unique email index prevents simultaneous duplicate registrations.
    users_collection.create_index("email", unique=True)

    # Existing users from the earlier tutorial can keep their IDs and passwords.
    # auth_version is a security generation number used to revoke all sessions.
    users_collection.update_many(
        {"auth_version": {"$exists": False}},
        {"$set": {"auth_version": 0}}
    )


if __name__ == "__main__":
    initialize_database()
    print("MongoDB connected successfully!")
    client.close()
