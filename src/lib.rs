use std::net::Ipv4Addr;

/// https://www.rfc-editor.org/rfc/rfc3489#section-11.1
#[non_exhaustive]
pub struct StunMessageType {}
impl StunMessageType {
    pub const BINDING_REQUEST: u16 = 0x0001;
    pub const BINDING_RESPONSE: u16 = 0x0101;
}

/// https://www.rfc-editor.org/rfc/rfc8489#section-18.3.1
#[non_exhaustive]
pub struct StunMessageAttributeType {}
impl StunMessageAttributeType {
    /// https://www.rfc-editor.org/rfc/rfc8489#section-14.1
    pub const MAPPED_ADDRESS: u16 = 0x0001;
}

/// https://www.rfc-editor.org/rfc/rfc8489#page-37
#[non_exhaustive]
pub struct StunMessageMappedAddressFamily {}
impl StunMessageMappedAddressFamily {
    pub const IPV4_FAMILY: u8 = 0x01;
    pub const IPV6_FAMILY: u8 = 0x02;
}

/// https://www.rfc-editor.org/rfc/rfc8489#section-14
#[derive(Debug)]
pub struct StunMessageAttribute<'a> {
    attribute_type: &'a [u8],
    attribute_length: &'a [u8],
    attribute_value: Option<&'a [u8]>,
}

impl<'a> StunMessageAttribute<'a> {
    pub fn attribute_type(&self) -> u16 {
        (self.attribute_type[0] as u16) << 8 | self.attribute_type[1] as u16
    }

    pub fn attribute_length(&self) -> u16 {
        (self.attribute_length[0] as u16) << 8 | self.attribute_length[1] as u16
    }

    pub fn as_mapped_address(&self) -> Option<(Ipv4Addr, u16)> {
        let t = self.attribute_type();
        if t != StunMessageAttributeType::MAPPED_ADDRESS {
            return None;
        }
        let v = self.attribute_value?;
        if v.len() != 8 {
            return None;
        }
        let family: u8 = v[1];
        if family != StunMessageMappedAddressFamily::IPV4_FAMILY {
            return None;
        }

        let port: u16 = (v[2] as u16) << 8 | v[3] as u16;
        Some((Ipv4Addr::new(v[4], v[5], v[6], v[7]), port))
    }
}

/// https://www.rfc-editor.org/rfc/rfc8489#section-5
#[derive(Debug)]
pub struct StunMessage<'a> {
    message_type: &'a [u8],
    message_length: &'a [u8],
    magic_cookie: &'a [u8],
    transaction_id: &'a [u8],
    body: Option<&'a [u8]>,
}

impl<'a> StunMessage<'a> {
    pub fn binding_request(tid: &[u8; 12]) -> [u8; 20] {
        let mut buffer = [0u8; 20];
        buffer[0..2].clone_from_slice(&StunMessageType::BINDING_REQUEST.to_be_bytes());
        buffer[2..4].clone_from_slice(&0u16.to_be_bytes());
        buffer[4..8].clone_from_slice(&0u32.to_be_bytes());
        buffer[8..20].clone_from_slice(tid);
        buffer
    }

    pub fn view(buffer: &'a [u8]) -> Option<StunMessage<'a>> {
        if buffer.len() < 20 || buffer.len() > 1280 {
            return None;
        }

        let body = if buffer.len() > 20 {
            Some(&buffer[20..])
        } else {
            None
        };

        Some(StunMessage {
            message_type: &buffer[0..2],
            message_length: &buffer[2..4],
            magic_cookie: &buffer[4..8],
            transaction_id: &buffer[8..20],
            body,
        })
    }

    pub fn message_type(&self) -> u16 {
        (self.message_type[0] as u16) << 8 | self.message_type[1] as u16
    }

    pub fn message_length(&self) -> u16 {
        (self.message_length[0] as u16) << 8 | self.message_length[1] as u16
    }

    pub fn magic_cookie(&self) -> u32 {
        (self.magic_cookie[4] as u32) << 24
            | (self.magic_cookie[5] as u32) << 16
            | (self.magic_cookie[6] as u32) << 8
            | (self.magic_cookie[7] as u32)
    }

    pub fn transaction_id(&self) -> &'a [u8] {
        self.transaction_id
    }

    pub fn body(&'a self) -> StunMessageBodyReader<'a> {
        StunMessageBodyReader {
            msg: self,
            index: 0,
        }
    }
}

pub struct StunMessageBodyReader<'a> {
    msg: &'a StunMessage<'a>,
    index: usize,
}

impl<'a> Iterator for StunMessageBodyReader<'a> {
    type Item = StunMessageAttribute<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if let Some(b) = self.msg.body {
            let mut a = StunMessageAttribute {
                attribute_type: &b[self.index..self.index + 2],
                attribute_length: &b[self.index + 2..self.index + 4],
                attribute_value: None,
            };

            if a.attribute_type() < 1 {
                return None;
            }

            let attribute_length = usize::from(a.attribute_length());
            if attribute_length > 0 && self.index + 4 + attribute_length <= b.len() {
                a.attribute_value = Some(&b[self.index + 4..self.index + 4 + attribute_length])
            }

            self.index += 4 + attribute_length;
            Some(a)
        } else {
            None
        }
    }
}
