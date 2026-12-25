//! Story 7.8: a client that does not take what it is sent.

use std::task::Waker;

use vilicus_proto::changes::STREAM_ID_LEN;
use vilicus_proto::client::Changed;

use super::*;

const LONG: Duration = Duration::from_secs(3600);

fn changed() -> Changed {
    Changed {
        everything: true,
        records: Vec::new(),
    }
}

fn next(events: &mut Events) -> Poll<Option<Bytes>> {
    let frame = Pin::new(events).poll_frame(&mut Context::from_waker(Waker::noop()));
    frame.map(|frame| {
        let frame = frame?.unwrap_or_else(|never| match never {});
        frame.into_data().ok()
    })
}

#[test]
fn a_client_that_takes_nothing_loses_its_stream_and_no_other_does() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let _entered = runtime.enter();
    let streams = Streams::new();
    let ids = [1, 2].map(|id| StreamId::from_bytes([id; STREAM_ID_LEN]));
    let (_close, closing) = watch::channel(false);
    let [mut slow, mut quick] = ids.map(|id| {
        let place = streams.place(None).expect("a place");
        let begun = streams.begin(id, to_json(&changed()), place);
        begun.until(closing.clone(), LONG)
    });
    // The first event waits for both.
    assert!(next(&mut quick).is_ready());
    let news = |number| {
        ids.map(|stream| StreamNews {
            stream,
            number,
            changed: Some(changed()),
        })
    };
    let count = u64::try_from(EVENTS_WAITING).expect("small");
    for number in 1..count {
        streams.tell(news(number).into());
        assert!(next(&mut quick).is_ready());
    }
    assert_eq!(streams.held().len(), 2);
    streams.tell(news(count).into());
    let of_quick = HeldStream {
        stream: ids[1],
        told: count,
    };
    assert_eq!(streams.held(), [of_quick]);
    // It has what was sent before, and then its end.
    for _ in 0..EVENTS_WAITING {
        assert!(matches!(next(&mut slow), Poll::Ready(Some(_))));
    }
    assert_eq!(next(&mut slow), Poll::Ready(None));
    assert!(matches!(next(&mut quick), Poll::Ready(Some(_))));
    assert_eq!(next(&mut quick), Poll::Pending);
    // Nobody asks about one that its client left.
    drop(quick);
    assert_eq!(streams.held(), []);
}
