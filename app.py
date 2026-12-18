import sqlite3
from contextlib import closing
from functools import wraps

from flask import Flask, render_template, request, redirect, url_for, session
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = "troque-por-um-texto-longo-e-secreto"


def conectar():
    con = sqlite3.connect("banco.db")
    con.row_factory = sqlite3.Row  # permite usar c["nome"] no HTML
    return con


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


def login_obrigatorio(funcao):
    """Bloqueia a rota para quem não está logado."""
    @wraps(funcao)
    def verificar(*args, **kwargs):
        if "usuario_id" not in session:
            return redirect(url_for("login"))
        return funcao(*args, **kwargs)
    return verificar


# ---------- cadastro e login de usuários ----------

@app.route("/", methods=["GET", "POST"])
def inicio():
    if request.method == "POST":
        if request.form["senha"] != request.form["confirmar_senha"]:
            return render_template("index.html", erro="As senhas não conferem")

        try:
            with closing(conectar()) as con, con:
                con.execute(
                    "INSERT INTO usuarios (nome, email, data_nascimento, senha, cpf) "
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
            usuario = con.execute(
                "SELECT id, senha FROM usuarios WHERE email = ?",
                (request.form["email"],),
            ).fetchone()

        if usuario and check_password_hash(usuario["senha"], request.form["senha"]):
            session["usuario_id"] = usuario["id"]
            return redirect(url_for("home"))

        return render_template("login.html", erro="Email ou senha incorretos")

    return render_template("login.html")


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
            "SELECT id, nome, cpf, email, telefone FROM clientes ORDER BY nome"
        ).fetchall()
    return render_template("home.html", clientes=clientes)


@app.route("/clientes/novo", methods=["GET", "POST"])
@login_obrigatorio
def novo_cliente():
    if request.method == "POST":
        try:
            with closing(conectar()) as con, con:
                con.execute(
                    "INSERT INTO clientes (nome, cpf, email, telefone, data_nascimento) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (
                        request.form["nome"],
                        request.form["cpf"],
                        request.form["email"],
                        request.form["telefone"],
                        request.form["data_nascimento"],
                    ),
                )
        except sqlite3.IntegrityError:
            return render_template("novo_cliente.html", erro="Já existe um cliente com esse CPF")

        return redirect(url_for("home"))

    return render_template("novo_cliente.html")


criar_tabelas()

@app.route("/clientes/<int:id>/excluir", methods=["POST"])
@login_obrigatorio
def excluir_cliente(id ):
    with closing(conectar()) as con, con:
        con.execute("DELETE FROM clientes WHERE id = ?", (id,))
    return redirect(url_for("home"))

@app.route("/editar_clientes/<int:id>", methods=["GET", "POST"])
@login_obrigatorio
def editar_clientes(id):
    with closing(conectar()) as con, con:
        cliente = con.execute(
            "SELECT * FROM cliente WHERE id = ?",
            (id,)
        ).fetchone()

    return render_template("editar_clientes.html", cliente=cliente)

















if __name__ == "__main__":
    app.run(debug=True)