//! A synthetic module for the resource ABI forms the plugin sample lacks: named types and
//! names, `#<decimal>` IDs, two languages and a string block.

use velamen_testkit::pe::resources::{Key, Node, lay_out, leaf, string_block};
use velamen_testkit::pe::{AMD64, Image, n32};

const RSRC_RVA: u32 = 0x1000;

fn tree() -> Node {
    Node::Dir(vec![
        (
            Key::Name("MYTYPE".into()),
            Node::Dir(vec![(
                Key::Id(1),
                Node::Dir(vec![
                    (Key::Id(0x0409), Node::Data(b"hello".to_vec())),
                    (Key::Id(0x0804), Node::Data("你好".as_bytes().to_vec())),
                ]),
            )]),
        ),
        (
            Key::Id(6),
            Node::Dir(vec![(
                Key::Id(7),
                leaf(0x0409, &string_block(&[(5, "named string")])),
            )]),
        ),
        (
            Key::Id(10),
            Node::Dir(vec![
                // `#12` names ID 12, so FindResource never finds this one.
                (Key::Name("#12".into()), leaf(0x0409, b"named #12")),
                (Key::Name("BLOB".into()), leaf(0x0409, b"named blob")),
                (Key::Id(0), leaf(0x0409, b"zero")),
                (Key::Id(12), leaf(0x0409, b"twelve")),
                (
                    Key::Id(201),
                    Node::Dir(vec![
                        (Key::Id(0x0409), Node::Data(b"en".to_vec())),
                        (Key::Id(0x0804), Node::Data(b"zh".to_vec())),
                    ]),
                ),
            ]),
        ),
    ])
}

pub(crate) fn image() -> Vec<u8> {
    build(Some(&tree()))
}

pub(crate) fn without_strings() -> Vec<u8> {
    build(Some(&Node::Dir(vec![(
        Key::Id(10),
        Node::Dir(vec![(Key::Id(12), leaf(0x0409, b"twelve"))]),
    )])))
}

pub(crate) fn without_resources() -> Vec<u8> {
    build(None)
}

fn build(resources: Option<&Node>) -> Vec<u8> {
    let image = Image::new(AMD64)
        .characteristics(0x2022)
        .base(0x1_8000_0000)
        .subsystem(2);
    let Some(resources) = resources else {
        return image.section(".data", RSRC_RVA, Vec::new()).build();
    };
    let rsrc = lay_out(resources, RSRC_RVA).bytes.0;
    let len = n32(rsrc.len());
    image
        .section(".rsrc", RSRC_RVA, rsrc)
        .section(
            ".data",
            (RSRC_RVA + len).next_multiple_of(0x1000),
            Vec::new(),
        )
        .dir(2, RSRC_RVA, len)
        .build()
}
