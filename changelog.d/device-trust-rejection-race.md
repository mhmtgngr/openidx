### Fixed

- A device trust rejection that raced an approval could record the request as rejected although the device had been trusted. The first decision now stands and the other is answered 409, as is any decision on a request that is no longer pending.
