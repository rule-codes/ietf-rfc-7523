public import IETF_RFC_6749
public import IETF_RFC_7521

extension IETF.RFC.`7521`.Client.Authentication {

    public init(jwt: IETF.RFC.`7523`.Assertion) throws(IETF.RFC.`6749`.Error) {
        try self.init(type: IETF.RFC.`7523`.Client.type, assertion: jwt.framework())
    }

    public var jwt: IETF.RFC.`7523`.Assertion? {
        get throws(IETF.RFC.`6749`.Error) {
            guard type.value == IETF.RFC.`7523`.Client.type.value else { return nil }
            return try IETF.RFC.`7523`.Assertion(assertion, parameter: "client_assertion")
        }
    }
}
