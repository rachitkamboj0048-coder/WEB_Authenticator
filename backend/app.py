from flask import Flask, send_from_directory
from flask_cors import CORS

from backend.routes.nids_routes import nids_bp
from backend.routes.phishing_routes import phishing_bp
from backend.routes.train_routes import train_bp
from backend.utils.logger import configure_logger


def create_app() -> Flask:
    app = Flask(__name__, static_folder="../frontend", static_url_path="")
    CORS(app)
    configure_logger()

    app.register_blueprint(phishing_bp)
    app.register_blueprint(nids_bp)
    app.register_blueprint(train_bp)

    @app.route("/")
    def index():
        return send_from_directory(app.static_folder, "index.html")

    @app.route("/health", methods=["GET"])
    def health():
        return {"status": "ok"}, 200

    return app


if __name__ == "__main__":
    application = create_app()
    application.run(host="0.0.0.0", port=5000, debug=True)
