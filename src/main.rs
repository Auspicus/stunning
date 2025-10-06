use std::net::UdpSocket;

use stunning::{StunMessage, StunMessageAttributeType};

fn main() {
    let id = [255u8; 12];
    let request = StunMessage::binding_request(&id);

    let socket = UdpSocket::bind(("0.0.0.0", 3478)).expect("Failed to bind");
    socket
        .connect(("stun.l.google.com", 3478))
        .expect("Failed to connect");
    socket
        .send(&request)
        .expect("Failed to send STUN binding request");
    let mut buffer = [0u8; 1280];
    socket
        .recv(&mut buffer)
        .expect("Failed to receive STUN binding response");

    let response = StunMessage::view(&buffer).expect("Failed to view buffer as StunMessage");
    if response.transaction_id() != id {
        panic!("Response did not contain the same transaction ID")
    }

    let mut reader = response.reader();
    let addr = reader
        .find(|a| a.attribute_type() == StunMessageAttributeType::MAPPED_ADDRESS)
        .expect("Failed to find at least one MAPPED_ADDRESS attribute")
        .as_mapped_address()
        .expect("Failed to parse MAPPED_ADDRESS attribute");

    println!("{:?}", addr.0)
}
