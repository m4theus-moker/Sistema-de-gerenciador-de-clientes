import sqlite3
from contextlib import closing

from flask import Flask, render_template, request, redirect, url_for, session
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = "troque-por-um-texto-longo-e-secreto"  # necessário para o session


def conectar():
    return sqlite3.connect("banco.db")


def criar_tabela():
    with closing(conectar()) as con, con:
        con.execute("""
            CREATE TABLE IF NOT EXISTS clientes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nome TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                data_nascimento TEXT NOT NULL,
                senha TEXT NOT NULL,
                cpf TEXT NOT NULL UNIQUE
            )
        """)


@app.route("/", methods=["GET", "POST"])
def inicio():
    if request.method == "POST":
        if request.form["senha"] != request.form["confirmar_senha"]:
            return render_template("index.html", erro="As senhas não conferem")

        try:
            with closing(conectar()) as con, con:
                con.execute(
                    "INSERT INTO clientes (nome, email, data_nascimento, senha, cpf) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (
                        request.form["nome"],
                        request.form["email"],
                        request.form["data_nascimento"],
                        generate_password_hash(request.form["senha"]),
                        request.form["cpf"],
                    ),
                )
        except sqlite3.IntegrityError:
            return render_template("index.html", erro="Email ou CPF já cadastrado")

        return render_template("index.html", mensagem="Cadastro realizado com sucesso!")

    return render_template("index.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        with closing(conectar()) as con:
            cliente = con.execute(
                "SELECT id, senha FROM clientes WHERE email = ?",
                (request.form["email"],),
            ).fetchone()

        if cliente and check_password_hash(cliente[1], request.form["senha"]):
            session["cliente_id"] = cliente[0]
            return redirect(url_for("home"))

        return render_template("login.html", erro="Email ou senha incorretos")

    return render_template("login.html")


@app.route("/home")
def home():
    if "cliente_id" not in session:
        return redirect(url_for("login"))
    return render_template("home.html")


@app.route("/sair")
def sair():
    session.clear()
    return redirect(url_for("login"))


criar_tabela()

if __name__ == "__main__":
    app.run(debug=True)