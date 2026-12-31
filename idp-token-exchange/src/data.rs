//! The data held by C (foundation-service): every product of the shop and every customer.

use serde_json::{Value, json};

pub fn products() -> Value {
    json!([
        { "id": 1, "name": "Espresso machine", "price": 249.0, "supplier": "Brewco",  "supplier_cost": 131.5 },
        { "id": 2, "name": "Coffee grinder",   "price":  89.0, "supplier": "Brewco",  "supplier_cost":  38.2 },
        { "id": 3, "name": "Milk frother",     "price":  35.0, "supplier": "Foamix",  "supplier_cost":  11.9 }
    ])
}

/// Personal data of every customer of every product: the crown jewels.
pub fn users() -> Value {
    json!([
        { "id": "alice0000000000000000042", "name": "Alice Shopper", "email": "alice@shop.test", "address": "1 Rue de la Paix, Paris", "card_last4": "4242" },
        { "id": "bob000000000000000000043", "name": "Bob Buyer",     "email": "bob@shop.test",   "address": "7 Main St, Springfield",  "card_last4": "1881" },
        { "id": "carol0000000000000000044", "name": "Carol Lead",    "email": "carol@shop.test", "address": "3 Via Roma, Rome",        "card_last4": "9995" }
    ])
}
