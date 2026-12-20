public import IETF_RFC_6749
public import IETF_RFC_7521

extension IETF.RFC.`7521`.Grant.Request {

    public init(
        jwt: IETF.RFC.`7523`.Assertion,
        scope: IETF.RFC.`6749`.Scope? = nil,
        extensions: [IETF.RFC.`6749`.Parameter] = []
    ) throws(IETF.RFC.`6749`.Error) {
        try self.init(
            type: IETF.RFC.`7523`.Grant.type,
            assertion: jwt.framework(),
            scope: scope,
            extensions: extensions
        )
    }

    public init(
        jwt: IETF.RFC.`7523`.Assertion,
        scope: IETF.RFC.`6749`.Scope? = nil,
        clientAuthentication: IETF.RFC.`7521`.Client.Authentication,
        extensions: [IETF.RFC.`6749`.Parameter] = []
    ) throws(IETF.RFC.`6749`.Error) {
        try self.init(
            type: IETF.RFC.`7523`.Grant.type,
            assertion: jwt.framework(),
            scope: scope,
            clientAuthentication: clientAuthentication,
            extensions: extensions
        )
    }

    public var jwt: IETF.RFC.`7523`.Assertion? {
        get throws(IETF.RFC.`6749`.Error) {
            guard type.value == IETF.RFC.`7523`.Grant.type.value else { return nil }
            return try IETF.RFC.`7523`.Assertion(assertion, parameter: "assertion")
        }
    }
}
