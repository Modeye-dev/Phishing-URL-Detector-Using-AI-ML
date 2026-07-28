from app import app, db
from sqlalchemy import text

with app.app_context():
    # Create new tables (ContactMessage)
    db.create_all()
    print("Created new tables.")

    # Add profile_image column to User table if it doesn't exist
    try:
        with db.engine.connect() as conn:
            conn.execute(text("ALTER TABLE user ADD COLUMN profile_image VARCHAR(120)"))
            conn.commit()
        print("Added profile_image column to User table.")
    except Exception as e:
        print(f"Column might already exist or error: {e}")
