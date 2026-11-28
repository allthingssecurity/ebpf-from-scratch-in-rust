// The shop's backend: products, carts, search and checkout, over plain HTTP
// on 127.0.0.1:8080 (nginx sits in front). One thread per connection.
use rusqlite::{params, Connection};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::Duration;
use tiny_http::{Header, Method, Request, Response, Server};

const DB: &str = "/var/lib/shop/shop.db";
const PAYMENT: &str = "127.0.0.1:9090";

// SHOP_CHECKOUT=safe turns on chapter 13's fixes: the order is written
// before the charge, and a failed write is an error reply, not a panic.
// Without it the shop behaves as in every other chapter.
static SAFE: OnceLock<bool> = OnceLock::new();
fn safe() -> bool {
    *SAFE.get_or_init(|| std::env::var("SHOP_CHECKOUT").is_ok_and(|v| v == "safe"))
}

// A thread that panics while holding the lock poisons it, and then every
// later lock().unwrap() panics too. In safe mode we take the lock anyway:
// SQLite has already rolled the failed statement back.
fn lock(db: &Mutex<Connection>) -> MutexGuard<'_, Connection> {
    if safe() {
        db.lock().unwrap_or_else(|e| e.into_inner())
    } else {
        db.lock().unwrap()
    }
}

fn main() {
    // Chapter 12 runs extra copies behind a load balancer; they get their own
    // address and database through these two variables.
    let listen = std::env::var("SHOP_LISTEN").unwrap_or("127.0.0.1:8080".into());
    let db_path = std::env::var("SHOP_DB").unwrap_or(DB.into());
    let db = Connection::open(&db_path).expect("open database");
    // FULL: SQLite calls fsync() at every commit, so an order survives a crash.
    db.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL;").unwrap();
    setup(&db);
    let db = Arc::new(Mutex::new(db));
    let server = Arc::new(Server::http(listen.as_str()).expect("bind"));
    eprintln!("shop-backend listening on {listen}, safe checkout: {}", safe());
    let workers: Vec<_> = (0..8)
        .map(|_| {
            let (server, db) = (server.clone(), db.clone());
            std::thread::spawn(move || {
                for req in server.incoming_requests() {
                    handle(req, &db);
                }
            })
        })
        .collect();
    for w in workers {
        w.join().unwrap();
    }
}

fn setup(db: &Connection) {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS products(id INTEGER PRIMARY KEY, name TEXT, price_cents INTEGER);
         CREATE TABLE IF NOT EXISTS cart(id INTEGER PRIMARY KEY, user INTEGER, product INTEGER, qty INTEGER);
         CREATE TABLE IF NOT EXISTS orders(id INTEGER PRIMARY KEY, total_cents INTEGER, paid INTEGER);",
    )
    .unwrap();
    let n: i64 = db.query_row("SELECT count(*) FROM products", [], |r| r.get(0)).unwrap();
    if n == 0 {
        let words = ["red", "blue", "steel", "wool", "travel", "kitchen", "garden", "desk"];
        let things = ["mug", "lamp", "scarf", "kettle", "chair", "backpack", "notebook", "plant"];
        let tx = db.unchecked_transaction().unwrap();
        for i in 0..5000 {
            let name = format!("{} {} {}", words[i % 8], things[(i / 8) % 8], i);
            tx.execute(
                "INSERT INTO products(name, price_cents) VALUES (?1, ?2)",
                params![name, 199 + (i * 37 % 9000) as i64],
            )
            .unwrap();
        }
        tx.commit().unwrap();
    }
}

#[inline(never)]
fn handle(mut req: Request, db: &Mutex<Connection>) {
    let url = req.url().to_string();
    let (path, query) = url.split_once('?').unwrap_or((&url, ""));
    let (code, body) = match (req.method(), path) {
        (Method::Get, "/health") => (200, "ok".to_string()),
        (Method::Get, "/products") => products(&lock(db)),
        (Method::Get, "/search") => search(&lock(db), param(query, "q")),
        (Method::Post, "/cart") => {
            add_to_cart(&lock(db), param(query, "user"), param(query, "product"))
        }
        (Method::Post, "/checkout") if safe() => checkout_safe(db, param(query, "user")),
        (Method::Post, "/checkout") => checkout(db, param(query, "user")),
        _ => (404, "not found".to_string()),
    };
    let mut sink = Vec::new();
    let _ = req.as_reader().read_to_end(&mut sink);
    let json = Header::from_bytes("Content-Type", "application/json").unwrap();
    let _ = req.respond(Response::from_string(body).with_status_code(code).with_header(json));
}

fn param<'a>(query: &'a str, key: &str) -> &'a str {
    query
        .split('&')
        .find_map(|kv| kv.strip_prefix(key).and_then(|v| v.strip_prefix('=')))
        .unwrap_or("")
}

// The handlers are #[inline(never)] so that chapter 9 can put a uprobe on
// each one; rustc had inlined them all into handle().
#[inline(never)]
fn products(db: &Connection) -> (u16, String) {
    let mut st = db
        .prepare("SELECT id, name, price_cents FROM products ORDER BY id LIMIT 20")
        .unwrap();
    let rows: Vec<String> = st
        .query_map([], |r| {
            let (id, name, price): (i64, String, i64) = (r.get(0)?, r.get(1)?, r.get(2)?);
            Ok(format!(r#"{{"id":{id},"name":"{name}","price_cents":{price}}}"#))
        })
        .unwrap()
        .filter_map(Result::ok)
        .collect();
    (200, format!("[{}]", rows.join(",")))
}

// Search scores every product name against the query in Rust, not in SQL. It
// is slow on purpose: it gives chapter 10's profiler a hot function to find.
#[inline(never)]
fn search(db: &Connection, q: &str) -> (u16, String) {
    let mut st = db.prepare("SELECT id, name FROM products").unwrap();
    let mut hits: Vec<(u32, i64, String)> = st
        .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))
        .unwrap()
        .filter_map(Result::ok)
        .map(|(id, name)| (score(&name, q), id, name))
        .filter(|h| h.0 > 0)
        .collect();
    hits.sort_by(|a, b| b.0.cmp(&a.0));
    let top: Vec<String> = hits
        .iter()
        .take(10)
        .map(|(s, id, name)| format!(r#"{{"id":{id},"name":"{name}","score":{s}}}"#))
        .collect();
    (200, format!("[{}]", top.join(",")))
}

// How many substrings of the query, of every length, appear in the name.
#[inline(never)]
fn score(name: &str, q: &str) -> u32 {
    let (name, q) = (name.as_bytes(), q.as_bytes());
    let mut s = 0;
    for i in 0..q.len() {
        for j in i + 1..=q.len() {
            if name.windows(j - i).any(|w| w.eq_ignore_ascii_case(&q[i..j])) {
                s += (j - i) as u32;
            }
        }
    }
    s
}

#[inline(never)]
fn add_to_cart(db: &Connection, user: &str, product: &str) -> (u16, String) {
    let (Ok(user), Ok(id)) = (user.parse::<i64>(), product.parse::<i64>()) else {
        return (400, "bad user or product".into());
    };
    let res = db.execute("INSERT INTO cart(user, product, qty) VALUES (?1, ?2, 1)", params![user, id]);
    match res {
        Ok(_) => (200, r#"{"added":true}"#.into()),
        Err(e) if safe() => (503, format!(r#"{{"error":"add to cart: {e}"}}"#)),
        Err(e) => panic!("add to cart: {e}"),
    }
}

// Checkout: total the cart, charge the payment API, write the order (one
// fsync), empty the cart. Chapters 9 and 13 measure and break these steps.
#[inline(never)]
fn checkout(db: &Mutex<Connection>, user: &str) -> (u16, String) {
    let Ok(user) = user.parse::<i64>() else { return (400, "bad user".into()) };
    let total: i64 = db
        .lock()
        .unwrap()
        .query_row(
            "SELECT coalesce(sum(p.price_cents * c.qty), 0)
             FROM cart c JOIN products p ON p.id = c.product WHERE c.user = ?1",
            params![user],
            |r| r.get(0),
        )
        .unwrap();
    if let Err(e) = pay(total) {
        return (502, format!(r#"{{"error":"payment: {e}"}}"#));
    }
    let db = db.lock().unwrap();
    let res = db.execute("INSERT INTO orders(total_cents, paid) VALUES (?1, 1)", params![total]);
    match res {
        Ok(_) => {
            let id = db.last_insert_rowid();
            db.execute("DELETE FROM cart WHERE user = ?1", params![user]).unwrap();
            (200, format!(r#"{{"order":{id},"total_cents":{total}}}"#))
        }
        // The customer has paid but the order is not saved: chapter 13's bug.
        Err(e) => (500, format!(r#"{{"error":"save order: {e}"}}"#)),
    }
}

// Chapter 13's fix. The order row exists before any money moves, as
// "pending" (paid = 0), and carries its id to the payment API, so every
// charge can be matched to an order later, whatever fails in between.
#[inline(never)]
fn checkout_safe(db: &Mutex<Connection>, user: &str) -> (u16, String) {
    let Ok(user) = user.parse::<i64>() else { return (400, "bad user".into()) };
    let total: i64 = match lock(db).query_row(
        "SELECT coalesce(sum(p.price_cents * c.qty), 0)
         FROM cart c JOIN products p ON p.id = c.product WHERE c.user = ?1",
        params![user],
        |r| r.get(0),
    ) {
        Ok(t) => t,
        Err(e) => return (503, format!(r#"{{"error":"read cart: {e}"}}"#)),
    };
    let id = {
        let db = lock(db);
        let res = db.execute(
            "INSERT INTO orders(total_cents, paid) VALUES (?1, 0)",
            params![total]);
        if let Err(e) = res {
            // Nothing charged yet: the customer can try again.
            return (503, format!(r#"{{"error":"save order: {e}"}}"#));
        }
        db.last_insert_rowid()
    };
    if let Err(e) = pay_order(total, Some(id)) {
        // The charge may or may not have happened (a timeout says
        // nothing); the pending row lets a reconciler ask later.
        return (502, format!(r#"{{"error":"payment: {e}","order":{id}}}"#));
    }
    for _ in 0..3 {
        let db = lock(db);
        // One transaction: an order marked paid with the cart still full
        // would charge the customer again at the next checkout.
        let done = db.unchecked_transaction().and_then(|tx| {
            tx.execute("UPDATE orders SET paid = 1 WHERE id = ?1", params![id])?;
            tx.execute("DELETE FROM cart WHERE user = ?1", params![user])?;
            tx.commit()
        });
        if done.is_ok() {
            return (200, format!(r#"{{"order":{id},"total_cents":{total}}}"#));
        }
        drop(db);
        std::thread::sleep(Duration::from_millis(10));
    }
    // Charged, and the order row is there, still marked pending.
    (500, format!(r#"{{"error":"mark paid","order":{id}}}"#))
}

fn pay(cents: i64) -> std::io::Result<()> {
    pay_order(cents, None)
}

fn pay_order(cents: i64, order: Option<i64>) -> std::io::Result<()> {
    let mut s = TcpStream::connect_timeout(&PAYMENT.parse().unwrap(), Duration::from_secs(2))?;
    s.set_read_timeout(Some(Duration::from_secs(2)))?;
    let body = match order {
        Some(id) => format!("amount={cents}&order={id}"),
        None => format!("amount={cents}"),
    };
    write!(
        s,
        "POST /pay HTTP/1.1\r\nHost: payments\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )?;
    let mut reply = String::new();
    s.read_to_string(&mut reply)?;
    if reply.starts_with("HTTP/1.1 200") {
        Ok(())
    } else {
        Err(std::io::Error::other("declined"))
    }
}
