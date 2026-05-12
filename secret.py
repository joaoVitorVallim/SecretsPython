"""
models.py
Modelos Pydantic alinhados com a tabela secret_manager.
"""

from __future__ import annotations
from etl.config import settings

from pydantic import BaseModel, ConfigDict, Field, field_validator

from psycopg2.extras import RealDictRow
from etl.adapters.jdbc import JDBCService

import base64
import hashlib
import json
from cryptography.fernet import Fernet

from datetime import datetime
from pathlib import Path
from typing import Any, Optional, Literal
from tempfile import NamedTemporaryFile
from loguru import logger

from etl.utils.datetime import parse_date


# ------------------------------------------------------------------ #
# Credential — payload livre que vai para a coluna JSONB              #
# ------------------------------------------------------------------ #

class Credential(BaseModel):
    model_config = ConfigDict(extra="allow", validate_assignment=True)

    auth_type: Optional[Literal[
        "basic",
        "bearer",
        "api_key",
        "mtls",
        "oauth2"
    ]] = None

    # Certificados
    client_cert: Optional[str] = None  # base64
    client_key:  Optional[str] = None  # base64
    ca_cert:     Optional[str] = None  # base64

    # Basic Auth
    username: Optional[str] = None
    password: Optional[str] = None

    # Tokens
    token: Optional[str] = None
    refresh_token: Optional[str] = None
    api_key: Optional[str] = None

    # VPN
    tls_auth:    Optional[str] = None  # OpenVPN (opcional)

    @field_validator("client_cert", "client_key", "ca_cert", mode="before")
    @classmethod
    def ensure_base64(cls, v):
        if v is None:
            return v

        if isinstance(v, bytes):
            return base64.b64encode(v).decode()

        if isinstance(v, str):
            # ver se já é base64
            try:
                base64.b64decode(v, validate=True)
                return v
            except Exception:
                return base64.b64encode(v.encode()).decode()

        raise TypeError("Tipo inválido para certificado")

    def _decode_base64(self, value: str | None, field_name: str) -> bytes:
        if not value:
            raise ValueError(f"{field_name} não informado")
        return base64.b64decode(value)

    def _write_temp_file(self, content: bytes, suffix: str) -> Path:
        tmp = NamedTemporaryFile(delete=False, suffix=suffix)
        tmp.write(content)
        tmp.flush()
        tmp.close()
        return Path(tmp.name)

    def get_client_cert_temp(self) -> Path:
        content = self._decode_base64(self.client_cert, "client_cert")
        return self._write_temp_file(content, ".crt")

    def get_client_key_temp(self) -> Path:
        content = self._decode_base64(self.client_key, "client_key")
        return self._write_temp_file(content, ".key")

    def to_jsonb(self) -> dict[str, Any]:
        """Serializa apenas os campos com valor para gravar no JSONB."""
        return self.model_dump(exclude_none=True)

    # def to_jsonb(self) -> dict[str, Any]:
    #     return {k: v for k, v in self.model_dump().items() if v is not None}


# ------------------------------------------------------------------ #
# ReferenceRow — gera o hash e o label legível                        #
# ------------------------------------------------------------------ #

class ReferenceRow(BaseModel):
    """
    Representa a chave de identificação de uma credencial.

    type         : 'API' | 'CERT' | 'DB' | qualquer string
    system       : nome do sistema  (ex: 'bling', 'tiptop')
    identifier   : login, CNPJ, ID externo, etc. (pode ser composto por tupla concatenada)
    """

    type:         str
    system:       str
    identifier:   str

    @property
    def label(self) -> str:
        """Label legível → TYPE:SYSTEM:IDENTIFIER"""
        return f"{self.type.upper()}:{self.system}:{self.identifier}"

    def md5_hash(self) -> str:
        return hashlib.md5(self.label.encode()).hexdigest()


# ------------------------------------------------------------------ #
# BaseSecret — representa uma linha de secret_manager                 #
# ------------------------------------------------------------------ #

class BaseSecret(BaseModel):
    reference_row: ReferenceRow
    credentials:   Credential
    reference_hash: str = Field(default="", init=False)
    is_active:      bool = True
    created_at:     datetime = Field(default_factory=datetime.now)
    deactivated_at: Optional[datetime] = None
    expires_at: Optional[datetime] = None


    def model_post_init(self, __context: Any) -> None:
        self.reference_hash = self.reference_row.md5_hash()

    @property
    def reference_label(self) -> str:
        return self.reference_row.label
    

# ------------------------------------------------------------------ #
# Encryption - Fernet                                                 #
# ------------------------------------------------------------------ #

def get_crypto_key() -> bytes:
    """Obtém a chave Fernet do ambiente."""
    return settings.keys_hash.fernet


def encrypt_credentials(cred_json: str) -> str:
    """Criptografa JSON canônico e retorna base64 do envelope Fernet."""
    key = get_crypto_key()
    f = Fernet(key)
    encrypted = f.encrypt(cred_json.encode("utf-8"))
    return base64.b64encode(encrypted).decode("utf-8")


def decrypt_credentials(encrypted_b64: str) -> str:
    """Descriptografa envelope Fernet e retorna JSON canônico."""
    key = get_crypto_key()
    f = Fernet(key)
    encrypted = base64.b64decode(encrypted_b64.encode("utf-8"))
    return f.decrypt(encrypted).decode("utf-8")


# ------------------------------------------------------------------ #
# Conexão com o BD - ETL History (secret_manager)                      #
# ------------------------------------------------------------------ #


def get_connection():
    """Cria uma conexão com o banco de secrets usando configurações do projeto.

    Usa `etl.config.settings.secrets_db` quando disponível, ou cai para
    `DATABASE_URL` do ambiente como fallback.
    """
    db = settings.etl_history
    
    return JDBCService(
            provider="postgresql",
            host=db.host,
            port=db.port,
            database=db.name,
            username=db.username,
            password=db.password,
        )


"""
repository.py
CRUD de BaseSecret sobre a tabela secret_manager (psycopg2 puro).

Lógica de rotação (conforme spec):
  1. Inativar a linha ativa atual (UPDATE).
  2. Inserir a nova credencial (INSERT).
  Ambos dentro da mesma transação via get_conn().
"""

# ------------------------------------------------------------------ #
# Helpers                                                              #
# ------------------------------------------------------------------ #

def _row_to_secret(row: RealDictRow) -> BaseSecret:
    """Converte uma linha da tabela em BaseSecret.
    
    O campo `credentials` é armazenado como {"_enc": "<base64>"} e é
    descriptografado aqui para recuperar os valores originais.
    """
    # O reference_row armazenado é o label TYPE:SYSTEM:IDENTIFIER.
    # O IDENTIFIER pode conter ":" (quando veio de tupla), então usamos maxsplit=2.
    parts = row["reference_row"].split(":", 2)
    if len(parts) < 3:
        raise ValueError(f"reference_row inválido: {row['reference_row']}")
    ref = ReferenceRow(
        type=parts[0],
        system=parts[1],
        identifier=parts[2],
    )
    cred_data: dict = row["credentials"] or {}
    
    # Se está criptografado (contém "_enc"), descriptografe
    if isinstance(cred_data, dict) and "_enc" in cred_data:
        try:
            canonical_json = decrypt_credentials(cred_data["_enc"])
            cred_data = json.loads(canonical_json)
        except Exception as e:
            logger.warning(f"Erro ao descriptografar credenciais: {e}")
            cred_data = {}
    
    cred = Credential(**cred_data)

    secret = BaseSecret(reference_row=ref, credentials=cred)
    secret.is_active = row["is_active"]
    secret.created_at = parse_date(row["created_at"]) if row["created_at"] else None
    secret.deactivated_at = (
        parse_date(row["deactivated_at"]) if row["deactivated_at"] else None
    )
    secret.expires_at = parse_date(row["expires_at"]) if row["expires_at"] else None
    return secret

def _json_serial(obj):
    """Serializa tipos não suportados pelo json padrão."""
    if isinstance(obj, datetime):
        return obj.isoformat()
    raise TypeError(f"Tipo não serializável: {type(obj)}")


def _format_expires_at(value: Optional[datetime]) -> Optional[str]:
    if value is None:
        return None
    return value.isoformat(sep=" ", timespec="seconds")


# ------------------------------------------------------------------ #
# Helpers de integração com JDBCService                               #
# ------------------------------------------------------------------ #


def _first(conn: JDBCService, sql: str, params: dict) -> dict | None:
    formatted = JDBCService._format_query_with_params(sql, params)
    for batch in conn.execute_query(formatted):
        if batch:
            return batch[0]
    return None


def _all(conn: JDBCService, sql: str, params: dict) -> list[dict]:
    formatted = JDBCService._format_query_with_params(sql, params)
    return [row for batch in conn.execute_query(formatted) for row in batch]


# ------------------------------------------------------------------ #
# INSERT                                                               #
# ------------------------------------------------------------------ #

def save_secret(secret: BaseSecret) -> int | None:
    canonical = json.dumps(secret.credentials.to_jsonb(), sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=_json_serial)
    encrypted_b64 = encrypt_credentials(canonical)

    sql = """
    INSERT INTO secret_manager (reference_hash, reference_row, credentials, expires_at)
    VALUES (:reference_hash, :reference_row, CAST(:credentials AS jsonb), :expires_at)
    RETURNING id
    """
    params = {
        "reference_hash": secret.reference_hash,
        "reference_row":  secret.reference_label,
        "credentials":    json.dumps({"_enc": encrypted_b64}, ensure_ascii=False),
        "expires_at":     _format_expires_at(secret.expires_at),
    }

    with get_connection() as conn:
        row = _first(conn, sql, params)
    return row["id"] if row else None


def rotate_secret(secret: BaseSecret) -> int | None:
    canonical = json.dumps(secret.credentials.to_jsonb(), sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=_json_serial)
    encrypted_b64 = encrypt_credentials(canonical)

    with get_connection() as conn:
        conn.execute_statement(
            """
            UPDATE secret_manager
               SET is_active = FALSE, deactivated_at = NOW()
             WHERE reference_hash = :reference_hash AND is_active = TRUE
            """,
            {"reference_hash": secret.reference_hash},
        )
        row = _first(conn, """
            INSERT INTO secret_manager (reference_hash, reference_row, credentials, expires_at)
            VALUES (:reference_hash, :reference_row, CAST(:credentials AS jsonb), :expires_at)
            RETURNING id
        """, {
            "reference_hash": secret.reference_hash,
            "reference_row":  secret.reference_label,
            "credentials":    json.dumps({"_enc": encrypted_b64}, ensure_ascii=False),
            "expires_at":     _format_expires_at(secret.expires_at),
        })
    return row["id"] if row else None


# ------------------------------------------------------------------ #
# SELECT                                                               #
# ------------------------------------------------------------------ #

def get_active(reference_hash: str) -> BaseSecret | None:
    with get_connection() as conn:
        row = _first(conn, """
            SELECT * FROM secret_manager
             WHERE reference_hash = :reference_hash AND is_active = TRUE
        """, {"reference_hash": reference_hash})
    return _row_to_secret(row) if row else None


def get_active_by_reference_row(reference_row: ReferenceRow) -> Optional[BaseSecret]:
    return get_active(reference_row.md5_hash())


def get_history(reference_hash: str) -> list[BaseSecret]:
    with get_connection() as conn:
        rows = _all(conn, """
            SELECT * FROM secret_manager
             WHERE reference_hash = :reference_hash
             ORDER BY created_at DESC
        """, {"reference_hash": reference_hash})
    return [_row_to_secret(r) for r in rows]


def get_history_by_reference_row(reference_row: ReferenceRow) -> Optional[BaseSecret]:
    return get_history(reference_row.md5_hash())


def get_by_id(secret_id: int) -> BaseSecret | None:
    with get_connection() as conn:
        row = _first(conn, "SELECT * FROM secret_manager WHERE id = :id", {"id": secret_id})
    return _row_to_secret(row) if row else None


def list_active(type: str | None = None, system: str | None = None, limit: int = 100, offset: int = 0) -> list[BaseSecret]:
    conditions = ["is_active = TRUE"]
    params: dict = {}

    if type:
        conditions.append("reference_row LIKE :type_filter")
        params["type_filter"] = f"{type.upper()}:%"
    if system:
        conditions.append("reference_row LIKE :system_filter")
        params["system_filter"] = f"%:{system}:%"

    params["limit"] = limit
    params["offset"] = offset

    where = " AND ".join(conditions)
    sql = f"SELECT * FROM secret_manager WHERE {where} ORDER BY created_at DESC LIMIT :limit OFFSET :offset"

    with get_connection() as conn:
        rows = _all(conn, sql, params)
    return [_row_to_secret(r) for r in rows]


def find_by_json_field(field: str, value: str) -> list[BaseSecret]:
    """
    Busca credenciais ativas por campo interno do JSONB.
    Como as credenciais são criptografadas, a filtragem ocorre em memória
    após descriptografar cada registro.

    Exemplo:
        find_by_json_field("username", "admin")
        find_by_json_field("token", "ghp_xxx")
    """
    with get_connection() as conn:
        rows = _all(conn, """
            SELECT * FROM secret_manager
             WHERE is_active = TRUE
               AND credentials ? '_enc'
             ORDER BY created_at DESC
        """, {})

    results = []
    for row in rows:
        try:
            cred_data: dict = row["credentials"] or {}

            if "_enc" not in cred_data:
                continue

            canonical_json = decrypt_credentials(cred_data["_enc"])
            decrypted: dict = json.loads(canonical_json)

            if decrypted.get(field) == value:
                results.append(_row_to_secret(row))

        except Exception as e:
            logger.warning(f"Erro ao descriptografar linha {row.get('id')}: {e}")
            continue

    return results


# ------------------------------------------------------------------ #
# DEACTIVATE                                                           #
# ------------------------------------------------------------------ #

def deactivate(reference_hash: str) -> bool:
    with get_connection() as conn:
        rows = _all(conn, """
            UPDATE secret_manager
               SET is_active = FALSE, deactivated_at = NOW()
             WHERE reference_hash = :reference_hash AND is_active = TRUE
            RETURNING id
        """, {"reference_hash": reference_hash})
    return len(rows) > 0


# ------------------------------------------------------------------ #
# SecretManager -> FACADE                                             #
# ------------------------------------------------------------------ #

class SecretManager:
    """
    Facade para gerenciamento de credenciais no banco de dados.

    Esta classe abstrai a criação de objetos (`ReferenceRow`, `Credential`, `BaseSecret`)
    e a interação com a camada de repositório, permitindo que o usuário trabalhe apenas
    com parâmetros simples (strings e dicts).

    Responsabilidades:
    - Construir a referência única da credencial
    - Criar objetos de domínio
    - Delegar operações para o repository (insert, update, select)

    Não possui estado interno e deve ser utilizada diretamente via métodos estáticos.

    Exemplo:
        SecretManager.save(
            type="API",
            system="bling",
            identifiers=("123",),
            credentials={"token": "abc"}
        )
    """


    # -------------------------#
    # Helpers                   #
    # -------------------------#

    @staticmethod
    def _normalize_identifier(
        *,
        identifiers: str | tuple[str, ...],
    ) -> str:
        if isinstance(identifiers, str):
            identifiers = (identifiers,) 

        parts = [str(item) for item in identifiers if item is not None and str(item) != ""]

        if not parts:
            raise ValueError("Informe 'identifiers' com pelo menos um valor")

        return ":".join(parts)

    @staticmethod
    def _build_reference(
        type: str,
        system: str,
        identifiers: str | tuple[str, ...],
    ) -> ReferenceRow:
        normalized_identifier = SecretManager._normalize_identifier(
            identifiers=identifiers,
        )
        return ReferenceRow(
            type=type,
            system=system,
            identifier=normalized_identifier,
        )

    @staticmethod
    def _build_secret(ref: ReferenceRow, credentials: dict, expires_at: Optional[datetime] = None) -> BaseSecret:
        secret = BaseSecret(
            reference_row=ref,
            credentials=Credential(**credentials),
            expires_at=expires_at,
        )
        return secret

    # -------------------------
    # CREATE / ROTATE
    # -------------------------

    @staticmethod
    def save(
        *,
        type: str,
        system: str,
        credentials: dict,
        identifiers: str | tuple[str, ...],
        expires_at: Optional[datetime] = None,
    ) -> int:
        ref = SecretManager._build_reference(type, system, identifiers)
        secret = SecretManager._build_secret(ref, credentials, expires_at)
        return save_secret(secret)

    @staticmethod
    def rotate(
        *,
        type: str,
        system: str,
        credentials: dict,
        identifiers: str | tuple[str, ...],
        expires_at: Optional[datetime] = None,
    ) -> int:
        ref = SecretManager._build_reference(type, system, identifiers)
        secret = SecretManager._build_secret(ref, credentials, expires_at)
        return rotate_secret(secret)

    # -------------------------
    # READ
    # -------------------------

    @staticmethod
    def get_active(
        *,
        type: str,
        system: str,
        identifiers: str | tuple[str, ...],
    ) -> Optional[BaseSecret]:
        ref = SecretManager._build_reference(type, system, identifiers)
        return get_active_by_reference_row(ref)

    @staticmethod
    def get_history(
        *,
        type: str,
        system: str,
        identifiers: str | tuple[str, ...],
    ) -> list[BaseSecret]:
        ref = SecretManager._build_reference(type, system, identifiers)
        return get_history_by_reference_row(ref)

    # -------------------------
    # DEACTIVATE
    # -------------------------

    @staticmethod
    def deactivate(
        *,
        type: str,
        system: str,
        identifiers: str | tuple[str, ...],
    ) -> bool:
        ref = SecretManager._build_reference(type, system, identifiers)
        return deactivate(ref.md5_hash())

