from pathlib import Path
from flask import Flask, render_template
from server.routes.auth import auth_bp
from server.routes.signing import signing_bp
from server.routes.voting import voting_bp
BASE_DIR = Path(__file__).resolve().parents[1]
def create_app():
    app = Flask(__name__, template_folder=str(BASE_DIR / 'frontend' / 'templates'), static_folder=str(BASE_DIR / 'frontend' / 'static'))
    app.register_blueprint(auth_bp, url_prefix='/api')
    app.register_blueprint(signing_bp, url_prefix='/api')
    app.register_blueprint(voting_bp, url_prefix='/api')
    @app.get('/')
    def index():
        return render_template('index.html')
    return app
if __name__ == '__main__':
    create_app().run(debug=True, host='127.0.0.1', port=5000)
