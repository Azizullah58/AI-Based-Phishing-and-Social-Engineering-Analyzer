from flask import Blueprint, render_template

pages_bp = Blueprint("pages", __name__)


@pages_bp.route("/")
def index():
    return render_template("index.html", active_page="home")


@pages_bp.route("/analyze/url")
def url_analysis():
    return render_template("url_analysis.html", active_page="url")


@pages_bp.route("/analyze/text")
def text_analysis():
    return render_template("text_analysis.html", active_page="text")


@pages_bp.route("/result")
def result():
    return render_template("result.html", active_page="history")


@pages_bp.route("/history")
def history():
    return render_template("history.html", active_page="history")


@pages_bp.route("/about")
def about():
    return render_template("about.html", active_page="about")
