"""Application entry point and factory for the User Registration System."""

from __future__ import annotations

import os

from dotenv import load_dotenv
from flask import Flask, redirect, render_template, session, url_for

from config import Config
from modules.administrator import administrator_bp
from modules.authentication import authentication_bp, get_csrf_token
from modules.database_access import init_db
from modules.profile import profile_bp
from modules.registration import registration_bp


def create_app(config_object: type[Config] | None = None) -> Flask:
    """Create and configure the Flask application instance."""
    load_dotenv()

    app = Flask(__name__)
    app.config.from_object(config_object or Config)

    with app.app_context():
        init_db(app.config["DATABASE_PATH"])

    app.jinja_env.globals["csrf_token"] = get_csrf_token

    app.register_blueprint(registration_bp)
    app.register_blueprint(authentication_bp)
    app.register_blueprint(profile_bp)
    app.register_blueprint(administrator_bp)

    @app.route("/")
    def index():
        if session.get("user_id"):
            if session.get("role") == "admin":
                return redirect(url_for("administrator.dashboard"))
            return redirect(url_for("profile.view_profile"))
        return render_template("index.html")

    @app.errorhandler(403)
    def forbidden(_error):
        return (
            render_template(
                "error.html",
                code=403,
                title="Access Denied",
                message="You do not have permission to access this resource.",
            ),
            403,
        )

    @app.errorhandler(404)
    def not_found(_error):
        return (
            render_template(
                "error.html",
                code=404,
                title="Page Not Found",
                message="The requested page could not be found.",
            ),
            404,
        )

    @app.errorhandler(500)
    def internal_error(_error):
        return (
            render_template(
                "error.html",
                code=500,
                title="Service Unavailable",
                message="The request could not be completed. Please try again later.",
            ),
            500,
        )

    return app


if __name__ == "__main__":
    application = create_app()
    debug_mode = os.environ.get("FLASK_ENV") == "development"
    application.run(debug=debug_mode)
