import os
from flask import Flask, jsonify, render_template, request


def create_app(enable_mock_api=None):
    app = Flask(__name__, template_folder="templates", static_folder="static")

    from frontend.routes.pages import pages_bp
    app.register_blueprint(pages_bp)

    if enable_mock_api is None:
        enable_mock_api = os.environ.get("ENABLE_MOCK_API", "1").lower() in ("1", "true", "yes")

    if enable_mock_api:
        from frontend.routes.mock_api import mock_api_bp
        app.register_blueprint(mock_api_bp)

    @app.errorhandler(404)
    def handle_not_found(error):
        if request.path.startswith("/api/"):
            return jsonify({"success": False, "error": "Endpoint not found."}), 404
        return render_template("404.html"), 404

    @app.errorhandler(500)
    def handle_server_error(error):
        if request.path.startswith("/api/"):
            return jsonify({"success": False, "error": "Internal server error."}), 500
        return render_template("500.html"), 500

    return app
