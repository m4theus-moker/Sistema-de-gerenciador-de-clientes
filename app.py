
import os
import sqlite3
import smtplib

from email.message import EmailMessage
from contextlib import closing
from functools import wraps
from dotenv import load_dotenv

from flask import Flask, render_template, request, redirect, url_for, session
from werkzeug.security import generate_password_hash, check_password_hash


# ---------- configurações ----------

load_dotenv()

app = Flask(__name__)
app.secret_key = os.getenv("FLASK_SECRET_KEY", "chave-temporaria-para-desenvolvimento")

EMAIL_REMETENTE = os.getenv("EMAIL_REMETENTE")
EMAIL_SENHA = os.getenv("EMAIL_SENHA")


# ---------- conexão com banco ----------

def conectar():
    con = sqlite3.connect("banco.db")
    con.row_factory = sqlite3.Row
    return con


# ---------- envio de email ----------

def enviar_email(destinatario, assunto, mensagem):
    if not EMAIL_REMETENTE or not EMAIL_SENHA:
        raise ValueError("As credenciais de email não foram configuradas.")

    email = EmailMessage()

    email["From"] = EMAIL_REMETENTE
    email["To"] = destinatario
    email["Subject"] = assunto

    email.set_content(mensagem)

    with smtplib.SMTP_SSL("smtp.gmail.com", 465) as servidor:
        servidor.login(EMAIL_REMETENTE, EMAIL_SENHA)
        servidor.send_message(email)


# ---------- criação das tabelas ----------

def criar_tabelas():
    with closing(conectar()) as con, con:
        con.execute("""
            CREATE TABLE IF NOT EXISTS usuarios (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nome TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                data_nascimento TEXT NOT NULL,
                senha TEXT NOT NULL,
                cpf TEXT NOT NULL UNIQUE
            )
        """)

        con.execute("""
            CREATE TABLE IF NOT EXISTS clientes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nome TEXT NOT NULL,
                cpf TEXT NOT NULL UNIQUE,
                email TEXT,
                telefone TEXT,
                data_nascimento TEXT,
                criado_em TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)


# ---------- proteção de rotas ----------

def login_obrigatorio(funcao):
    @wraps(funcao)
    def verificar(*args, **kwargs):
        if "usuario_id" not in session:
            return redirect(url_for("login"))

        return funcao(*args, **kwargs)

    return verificar


# ---------- cadastro e login ----------

@app.route("/", methods=["GET", "POST"])
def inicio():
    if request.method == "POST":

        if request.form["senha"] != request.form["confirmar_senha"]:
            return render_template(
                "index.html",
                erro="As senhas não conferem"
            )

        try:
            with closing(conectar()) as con, con:
                con.execute(
                    """
                    INSERT INTO usuarios
                    (nome, email, data_nascimento, senha, cpf)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        request.form["nome"],
                        request.form["email"],
                        request.form["data_nascimento"],
                        generate_password_hash(request.form["senha"]),
                        request.form["cpf"],
                    ),
                )

        except sqlite3.IntegrityError:
            return render_template(
                "index.html",
                erro="Email ou CPF já cadastrado"
            )

        return render_template(
            "index.html",
            mensagem="Cadastro realizado com sucesso!"
        )

    return render_template("index.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":

        with closing(conectar()) as con:
            usuario = con.execute(
                "SELECT id, senha FROM usuarios WHERE email = ?",
                (request.form["email"],),
            ).fetchone()

        if usuario and check_password_hash(
            usuario["senha"],
            request.form["senha"]
        ):
            session["usuario_id"] = usuario["id"]
            return redirect(url_for("home"))

        return render_template(
            "login.html",
            erro="Email ou senha incorretos"
        )

    return render_template("login.html")


@app.route("/Esqueceu-senha")
def Esqueceu_senha():
    return render_template("Esqueceu_senha.html")


@app.route("/sair")
def sair():
    session.clear()
    return redirect(url_for("login"))


# ---------- gerenciamento de clientes ----------

@app.route("/home")
@login_obrigatorio
def home():
    with closing(conectar()) as con:
        clientes = con.execute(
            """
            SELECT id, nome, cpf, email, telefone
            FROM clientes
            ORDER BY nome
            """
        ).fetchall()

    return render_template("home.html", clientes=clientes)


@app.route("/clientes/novo", methods=["GET", "POST"])
@login_obrigatorio
def novo_cliente():
    if request.method == "POST":

        try:
            with closing(conectar()) as con, con:
                con.execute(
                    """
                    INSERT INTO clientes
                    (nome, cpf, email, telefone, data_nascimento)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        request.form["nome"],
                        request.form["cpf"],
                        request.form["email"],
                        request.form["telefone"],
                        request.form["data_nascimento"],
                    ),
                )

        except sqlite3.IntegrityError:
            return render_template(
                "novo_cliente.html",
                erro="Já existe um cliente com esse CPF"
            )

        return redirect(url_for("home"))

    return render_template("novo_cliente.html")


@app.route("/editar_clientes/<int:id>", methods=["GET", "POST"])
@login_obrigatorio
def editar_clientes(id):

    with closing(conectar()) as con:
        cliente = con.execute(
            "SELECT * FROM clientes WHERE id = ?",
            (id,)
        ).fetchone()

    if cliente is None:
        return redirect(url_for("home"))

    if request.method == "POST":

        try:
            with closing(conectar()) as con, con:
                con.execute(
                    """
                    UPDATE clientes
                    SET nome = ?, cpf = ?, email = ?,
                        telefone = ?, data_nascimento = ?
                    WHERE id = ?
                    """,
                    (
                        request.form["nome"],
                        request.form["cpf"],
                        request.form["email"],
                        request.form["telefone"],
                        request.form["data_nascimento"],
                        id,
                    ),
                )

        except sqlite3.IntegrityError:
            return render_template(
                "editar_clientes.html",
                cliente=cliente,
                erro="Já existe um cliente com esse CPF"
            )

        return redirect(url_for("home"))

    return render_template(
        "editar_clientes.html",
        cliente=cliente
    )


# ---------- exclusão de clientes ----------

@app.route("/clientes/<int:id>/excluir", methods=["POST"])
@login_obrigatorio
def excluir_cliente(id):

    with closing(conectar()) as con, con:
        con.execute(
            "DELETE FROM clientes WHERE id = ?",
            (id,)
        )

    return redirect(url_for("home"))


# ---------- inicialização ----------

criar_tabelas()

if __name__ == "__main__":
    app.run(debug=True)
