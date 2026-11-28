// A fake payment provider on 127.0.0.1:9090. It takes about 20 ms per charge,
// like a real one across the internet, and always says yes.
// GET /count prints how many charges it has approved since it started, and
// the order ids it was given (chapter 13 checks them against the orders
// table); every other request is a charge, as before.
use std::io::Read;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tiny_http::{Response, Server};

fn main() {
    let server = Server::http("127.0.0.1:9090").expect("bind 9090");
    eprintln!("shop-payment listening on 127.0.0.1:9090");
    // (charges approved, order ids that came with them)
    let ledger = Arc::new(Mutex::new((0u64, Vec::<i64>::new())));
    for mut req in server.incoming_requests() {
        if req.url() == "/count" {
            let l = ledger.lock().unwrap();
            let ids: Vec<String> = l.1.iter().map(|i| i.to_string()).collect();
            let _ = req.respond(Response::from_string(format!("{}\n{}\n", l.0, ids.join(" "))));
            continue;
        }
        let ledger = ledger.clone();
        std::thread::spawn(move || {
            let mut body = String::new();
            let _ = req.as_reader().read_to_string(&mut body);
            let order = body.split('&').find_map(|kv| kv.strip_prefix("order="));
            let order = order.and_then(|v| v.parse::<i64>().ok());
            std::thread::sleep(Duration::from_millis(20));
            // The charge counts once the provider has decided, whether or
            // not the reply reaches the shop.
            {
                let mut l = ledger.lock().unwrap();
                l.0 += 1;
                l.1.extend(order);
            }
            let _ = req.respond(Response::from_string(r#"{"status":"approved"}"#));
        });
    }
}
