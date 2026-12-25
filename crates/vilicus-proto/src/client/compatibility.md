# What a client does with what it does not know

A client may be older than its server, and something else may answer in the place of the Gateway.

- An error whose code it does not know: it goes by the `retry_class`, and shows a general message.
- A `retry_class` it does not know: it takes it for `unknown_outcome`.
- A field of an answer it does not know: it leaves it out of account.
- A new variant of a choice, or a new name in a closed set, other than an error, comes in an answer only under a new version of the path. An older client never meets one.
- An answer that is not of its declared type and has no error either, such as one that the HTTP library of the Gateway refuses itself (400 or 431 without a body) or one of a reverse proxy: a request that changes nothing may be sent again; that of a call is taken for `unknown_outcome`.
- A call sent again keeps its `call_id` and its body. The confirmation of a step-up sent again is answered with what became of the first, or that it is not known. A login sent again is refused, as its challenge was used. A client does not send any other call of unknown outcome again by itself.
- A new field of a request is optional, or comes under a new version of the path: the server would refuse an older client, which leaves it out.

The server is never as lenient: what a client sends and the server does not know is refused.
