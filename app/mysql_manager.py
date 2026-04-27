import random
import re
from typing import Dict, List, Optional

import pymysql
from pymysql.cursors import DictCursor

IDENT_RE = re.compile(r'^[A-Za-z0-9_]+$')
SYSTEM_DATABASES = {'information_schema', 'mysql', 'performance_schema', 'sys'}


class MySQLManagerError(RuntimeError):
    pass


def _validate_identifier(name: str, label: str) -> str:
    if not name or not IDENT_RE.fullmatch(name):
        raise MySQLManagerError(f'Invalid {label}: only letters, numbers, and underscore are allowed')
    return name


def _quote_ident(name: str) -> str:
    return f"`{_validate_identifier(name, 'identifier')}`"


def _connect(config: Dict, database: Optional[str] = None):
    target_db = database if database is not None else config.get('database')
    try:
        return pymysql.connect(
            host=config.get('host', '127.0.0.1'),
            port=int(config.get('port', 3306)),
            user=config.get('user'),
            password=config.get('password', ''),
            database=target_db,
            charset='utf8mb4',
            autocommit=False,
            cursorclass=DictCursor,
            connect_timeout=8,
            read_timeout=30,
            write_timeout=30,
        )
    except pymysql.MySQLError as exc:
        raise MySQLManagerError(str(exc)) from exc


def test_connection(config: Dict) -> Dict:
    conn = _connect(config)
    try:
        with conn.cursor() as cur:
            cur.execute('SELECT VERSION() AS version, DATABASE() AS current_db')
            row = cur.fetchone() or {}
        return {
            'status': 'ok',
            'version': row.get('version'),
            'current_db': row.get('current_db'),
            'host': config.get('host', '127.0.0.1'),
            'port': int(config.get('port', 3306)),
        }
    finally:
        conn.close()


def list_databases(config: Dict, include_system: bool = False) -> List[str]:
    conn = _connect(config)
    try:
        with conn.cursor() as cur:
            cur.execute('SHOW DATABASES')
            rows = cur.fetchall() or []
        names = [next(iter(item.values())) for item in rows]
        if not include_system:
            names = [name for name in names if name not in SYSTEM_DATABASES]
        return sorted(names)
    finally:
        conn.close()


def list_tables(config: Dict, database: str) -> List[Dict]:
    database = _validate_identifier(database, 'database')
    conn = _connect(config, database=database)
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT table_name, table_rows, table_comment
                FROM information_schema.tables
                WHERE table_schema = %s AND table_type = 'BASE TABLE'
                ORDER BY table_name
                """,
                (database,),
            )
            rows = cur.fetchall() or []
        return [
            {
                'table_name': item.get('table_name') or item.get('TABLE_NAME'),
                'table_rows': int(item.get('table_rows') or item.get('TABLE_ROWS') or 0),
                'table_comment': item.get('table_comment') or item.get('TABLE_COMMENT') or '',
            }
            for item in rows
        ]
    finally:
        conn.close()


def preview_table(config: Dict, database: str, table: str, limit: int = 20) -> Dict:
    database = _validate_identifier(database, 'database')
    table = _validate_identifier(table, 'table')
    limit = max(1, min(int(limit), 200))
    conn = _connect(config, database=database)
    try:
        with conn.cursor() as cur:
            cur.execute(f'SELECT COUNT(*) AS total_rows FROM {_quote_ident(table)}')
            total_rows = int((cur.fetchone() or {}).get('total_rows') or 0)
            cur.execute(f'SELECT * FROM {_quote_ident(table)} LIMIT {limit}')
            rows = cur.fetchall() or []
            columns = list(rows[0].keys()) if rows else []
            if not columns:
                cur.execute(f'SELECT * FROM {_quote_ident(table)} LIMIT 0')
                columns = [desc[0] for desc in cur.description] if cur.description else []
        return {
            'database': database,
            'table': table,
            'columns': columns,
            'rows': rows,
            'row_count': total_rows,
            'preview_limit': limit,
        }
    finally:
        conn.close()


def fetch_table_payload(config: Dict, database: str, table: str, limit: int = 200) -> Dict:
    preview = preview_table(config=config, database=database, table=table, limit=min(limit, 500))
    rows = []
    for row in preview['rows']:
        rows.append([row.get(col, '') for col in preview['columns']])
    return {
        'table_name': f'{database}.{table}',
        'columns': preview['columns'],
        'rows': rows,
    }


def _demo_rows() -> Dict[str, List[tuple]]:
    names = ['\u5f20\u6668', '\u674e\u96e8\u6850', '\u738b\u6d69\u7136', '\u8d75\u96ea\u6674', '\u9648\u601d\u8fdc', '\u5218\u4f73\u5b81', '\u9ec4\u5b50\u8f69', '\u5468\u4f9d\u7433']
    phones = ['13800138000', '13900139001', '13700137002', '13600136003', '13500135004', '18812345678', '18688886666', '15066667777']
    emails = ['zhangchen@example.com', 'liyutong@example.com', 'wanghaoran@example.com', 'zhaoxueqing@example.com', 'chensiyuan@example.com', 'liujianning@example.com', 'huangzixuan@example.com', 'zhouyilin@example.com']
    ids = ['11010519491231002X', '320311770706001', '440524188001010014', '370982199402103512', '330106198707082211', '510107199111113527', '420106198603050019', '610104199512124831']
    addresses = ['\u5317\u4eac\u5e02\u671d\u9633\u533a\u5efa\u56fd\u8def88\u53f7', '\u4e0a\u6d77\u5e02\u6d66\u4e1c\u65b0\u533a\u6768\u9ad8\u5357\u8def168\u53f7', '\u5e7f\u5dde\u5e02\u5929\u6cb3\u533a\u4f53\u80b2\u897f\u8def99\u53f7', '\u6df1\u5733\u5e02\u5357\u5c71\u533a\u79d1\u6280\u56ed\u4e2d\u4e00\u8def18\u53f7', '\u676d\u5dde\u5e02\u897f\u6e56\u533a\u6587\u4e09\u8def206\u53f7', '\u6210\u90fd\u5e02\u9ad8\u65b0\u533a\u5929\u5e9c\u5927\u9053\u5317\u6bb588\u53f7', '\u6b66\u6c49\u5e02\u6b66\u660c\u533a\u4e2d\u5317\u8def66\u53f7', '\u897f\u5b89\u5e02\u96c1\u5854\u533a\u79d1\u6280\u4e8c\u8def55\u53f7']
    employers = ['\u5317\u8fb0\u79d1\u6280', '\u6d77\u5cb3\u6570\u636e', '\u661f\u6808\u91d1\u878d', '\u4e91\u6865\u96f6\u552e', '\u542f\u660e\u533b\u7597', '\u65b0\u6f9c\u7269\u6d41', '\u8861\u77f3\u54a8\u8be2', '\u666f\u5ddd\u80fd\u6e90']
    cards = ['6222020202020202001', '6217003810001234567', '6228480402564890018', '6214830210345678901', '6227003322110099887', '6230580000001234567', '6212261200004567890', '6225881234567890123']
    balances = [12880.50, 5600.00, 90321.76, 450.30, 22340.99, 7655.18, 100200.00, 3888.66]
    transcripts = [
        '\u5ba2\u6237\u63d0\u4f9b\u8eab\u4efd\u8bc1\u53f7\u548c\u94f6\u884c\u5361\u53f7\uff0c\u8981\u6c42\u5bfc\u51fa\u8fd1\u4e09\u4e2a\u6708\u6d88\u8d39\u660e\u7ec6\u3002',
        '\u7528\u6237\u6765\u7535\u6838\u5b9e\u624b\u673a\u53f7\u548c\u5bb6\u5ead\u4f4f\u5740\u540e\uff0c\u7533\u8bf7\u4fee\u6539\u90ae\u7bb1\u5730\u5740\u3002',
        '\u5de5\u5355\u4e2d\u5305\u542b\u5ba2\u6237\u59d3\u540d\u3001\u8eab\u4efd\u8bc1\u53f7\u7801\u53ca\u9000\u6b3e\u94f6\u884c\u5361\u4fe1\u606f\u3002',
        '\u5ba2\u670d\u8bb0\u5f55\u4e2d\u63d0\u5230\u5c06\u6570\u636e\u5bfc\u51fa\u7ed9\u5916\u5305\u6d4b\u8bd5\u56e2\u961f\u8fdb\u884c\u8054\u8c03\u3002',
        '\u5ba2\u6237\u8981\u6c42\u5c06\u8d26\u5355\u53d1\u9001\u5230\u4e2a\u4eba\u90ae\u7bb1\uff0c\u5e76\u9644\u5e26\u6700\u65b0\u5730\u5740\u3002',
        '\u8fd0\u7ef4\u6392\u969c\u65e5\u5fd7\u9644\u5e26\u624b\u673a\u53f7\u548c\u8eab\u4efd\u8bc1\u622a\u56fe\u6587\u4ef6\u540d\u3002',
        '\u8425\u9500\u6d3b\u52a8\u540d\u5355\u542b\u59d3\u540d\u3001\u624b\u673a\u53f7\u3001\u6d88\u8d39\u91d1\u989d\u548c\u5bb6\u5ead\u4f4f\u5740\u3002',
        '\u98ce\u63a7\u590d\u6838\u8bb0\u5f55\u4e2d\u5305\u542b\u94f6\u884c\u5361\u53f7\u548c\u8eab\u4efd\u8bc1\u5c3e\u53f7\u6bd4\u5bf9\u8bf4\u660e\u3002',
    ]
    export_rows = [
        ('ops_admin', 'database_export', '\u5bfc\u51fa\u5ba2\u6237\u5168\u91cf\u4e3b\u6570\u636e', 'full_name,id_card_no,phone_number,email,home_address', 'pending'),
        ('analyst_a', 'analytics', '\u6784\u5efa\u5ba2\u6237\u6d88\u8d39\u753b\u50cf', 'customer_id,full_name,phone_number,account_balance', 'approved'),
        ('vendor_pm', 'outsourcing', '\u5916\u5305\u6d4b\u8bd5\u8054\u8c03', 'full_name,phone_number,id_card_no,bank_card_no', 'rejected'),
        ('cs_manager', 'customer_service', '\u5de5\u5355\u56de\u6eaf', 'full_name,contact_phone,conversation_text', 'approved'),
    ]

    profiles = []
    accounts = []
    cases = []
    rnd = random.Random(42)
    note_labels = ['\u9ad8\u51c0\u503c', '\u6d3b\u8dc3\u7528\u6237', '\u5f85\u56de\u8bbf', '\u9ad8\u98ce\u9669\u5bfc\u51fa\u5173\u6ce8']
    for idx, name in enumerate(names, start=1):
        profiles.append((
            name,
            ids[idx - 1],
            phones[idx - 1],
            emails[idx - 1],
            addresses[idx - 1],
            addresses[idx - 1][:3],
            employers[idx - 1],
            '\u5ba2\u6237\u6807\u7b7e: ' + rnd.choice(note_labels),
        ))
        accounts.append((idx, cards[idx - 1], balances[idx - 1], rnd.choice(['high', 'medium']), f'10.10.0.{idx}', rnd.choice(['database_export', 'analytics', 'testing'])))
        cases.append((idx, phones[idx - 1], emails[idx - 1], transcripts[idx - 1], f'case_{idx}_idcard_scan.png'))
    return {
        'customer_profiles': profiles,
        'customer_accounts': accounts,
        'support_cases': cases,
        'marketing_exports': export_rows,
    }


def setup_demo_database(config: Dict, database_name: str = 'privacy_demo') -> Dict:
    database_name = _validate_identifier(database_name, 'database_name')
    root_conn = _connect(config)
    try:
        with root_conn.cursor() as cur:
            cur.execute(f'CREATE DATABASE IF NOT EXISTS `{database_name}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci')
        root_conn.commit()
    finally:
        root_conn.close()

    conn = _connect(config, database=database_name)
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS customer_profiles (
                    customer_id BIGINT PRIMARY KEY AUTO_INCREMENT,
                    full_name VARCHAR(64) NOT NULL,
                    id_card_no VARCHAR(32) NOT NULL,
                    phone_number VARCHAR(32) NOT NULL,
                    email VARCHAR(128),
                    home_address VARCHAR(255),
                    city VARCHAR(64),
                    employer VARCHAR(128),
                    notes TEXT
                ) CHARACTER SET utf8mb4
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS customer_accounts (
                    account_id BIGINT PRIMARY KEY AUTO_INCREMENT,
                    customer_id BIGINT NOT NULL,
                    bank_card_no VARCHAR(32) NOT NULL,
                    account_balance DECIMAL(12, 2),
                    risk_level VARCHAR(32),
                    last_login_ip VARCHAR(64),
                    last_export_scene VARCHAR(64)
                ) CHARACTER SET utf8mb4
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS support_cases (
                    case_id BIGINT PRIMARY KEY AUTO_INCREMENT,
                    customer_id BIGINT NOT NULL,
                    contact_phone VARCHAR(32),
                    contact_email VARCHAR(128),
                    conversation_text TEXT,
                    attachment_name VARCHAR(255)
                ) CHARACTER SET utf8mb4
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS marketing_exports (
                    export_id BIGINT PRIMARY KEY AUTO_INCREMENT,
                    requested_by VARCHAR(64),
                    target_scene VARCHAR(64),
                    export_reason VARCHAR(255),
                    selected_columns VARCHAR(255),
                    approval_status VARCHAR(32)
                ) CHARACTER SET utf8mb4
                """
            )
            for table_name in ['customer_profiles', 'customer_accounts', 'support_cases', 'marketing_exports']:
                cur.execute(f'TRUNCATE TABLE `{table_name}`')

            rows = _demo_rows()
            cur.executemany(
                'INSERT INTO customer_profiles (full_name, id_card_no, phone_number, email, home_address, city, employer, notes) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)',
                rows['customer_profiles'],
            )
            cur.executemany(
                'INSERT INTO customer_accounts (customer_id, bank_card_no, account_balance, risk_level, last_login_ip, last_export_scene) VALUES (%s,%s,%s,%s,%s,%s)',
                rows['customer_accounts'],
            )
            cur.executemany(
                'INSERT INTO support_cases (customer_id, contact_phone, contact_email, conversation_text, attachment_name) VALUES (%s,%s,%s,%s,%s)',
                rows['support_cases'],
            )
            cur.executemany(
                'INSERT INTO marketing_exports (requested_by, target_scene, export_reason, selected_columns, approval_status) VALUES (%s,%s,%s,%s,%s)',
                rows['marketing_exports'],
            )
        conn.commit()
        return {
            'status': 'ok',
            'database': database_name,
            'tables_created': ['customer_profiles', 'customer_accounts', 'support_cases', 'marketing_exports'],
            'row_summary': {
                'customer_profiles': len(rows['customer_profiles']),
                'customer_accounts': len(rows['customer_accounts']),
                'support_cases': len(rows['support_cases']),
                'marketing_exports': len(rows['marketing_exports']),
            },
        }
    except pymysql.MySQLError as exc:
        conn.rollback()
        raise MySQLManagerError(str(exc)) from exc
    finally:
        conn.close()
