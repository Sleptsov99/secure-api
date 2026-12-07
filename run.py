from app import create_app

app = create_app()

if __name__ == "__main__":
    # Для разработки. В продакшене использовать gunicorn и HTTPS.
    app.run(host="127.0.0.1", port=5000)
