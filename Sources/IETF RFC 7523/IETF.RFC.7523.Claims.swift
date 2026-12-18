public import IETF_RFC
public import IETF_RFC_8259

extension IETF.RFC.`7523` {

    @frozen public struct Claims: Hashable, Sendable {

        public let issuer: String

        public let subject: String

        public let audience: [String]

        public let expiration: Int64

        public let notBefore: Int64?

        public let issued: Int64?

        public let identifier: String?

        public let extensions: IETF.RFC.`8259`.Object

        public init(
            issuer: String,
            subject: String,
            audience: [String],
            expiration: Int64,
            notBefore: Int64? = nil,
            issued: Int64? = nil,
            identifier: String? = nil,
            extensions: IETF.RFC.`8259`.Object = [:]
        ) throws(IETF.RFC.`7523`.Error) {
            guard !issuer.isEmpty else { throw .invalidClaim("iss", reason: "is empty") }
            guard !subject.isEmpty else { throw .invalidClaim("sub", reason: "is empty") }
            guard !audience.isEmpty else { throw .invalidClaim("aud", reason: "names no audience") }
            guard !audience.contains(where: \.isEmpty) else {
                throw .invalidClaim("aud", reason: "names an empty audience")
            }
            if identifier?.isEmpty == true { throw .invalidClaim("jti", reason: "is empty") }
            for name in extensions.keys where Self.names.contains(name) {
                throw .invalidClaim(name, reason: "is given as an extension")
            }
            self.issuer = issuer
            self.subject = subject
            self.audience = audience
            self.expiration = expiration
            self.notBefore = notBefore
            self.issued = issued
            self.identifier = identifier
            self.extensions = extensions
        }
    }
}

extension IETF.RFC.`7523`.Claims {

    static let names: Set<String> = ["iss", "sub", "aud", "exp", "nbf", "iat", "jti"]

    public init(json: IETF.RFC.`8259`.Object) throws(IETF.RFC.`7523`.Error) {
        guard let issuer = try IETF.RFC.`7523`.JSON.string(json, "iss") else { throw .missingClaim("iss") }
        guard let subject = try IETF.RFC.`7523`.JSON.string(json, "sub") else { throw .missingClaim("sub") }
        guard let expiration = try IETF.RFC.`7523`.JSON.seconds(json, "exp") else { throw .missingClaim("exp") }
        try self.init(
            issuer: issuer,
            subject: subject,
            audience: Self.audience(json),
            expiration: expiration,
            notBefore: IETF.RFC.`7523`.JSON.seconds(json, "nbf"),
            issued: IETF.RFC.`7523`.JSON.seconds(json, "iat"),
            identifier: IETF.RFC.`7523`.JSON.string(json, "jti"),
            extensions: .init(json.filter { !Self.names.contains($0.key) })
        )
    }

    public var json: IETF.RFC.`8259`.Object {
        var members: [(key: String, value: IETF.RFC.`8259`.Value)] = [
            (key: "iss", value: .string(issuer)),
            (key: "sub", value: .string(subject)),
            (
                key: "aud",
                value: audience.count == 1 ? .string(audience[0]) : .array(.init(audience.map { .string($0) }))
            ),
            (key: "exp", value: .number(.init(expiration))),
        ]
        if let notBefore { members.append((key: "nbf", value: .number(.init(notBefore)))) }
        if let issued { members.append((key: "iat", value: .number(.init(issued)))) }
        if let identifier { members.append((key: "jti", value: .string(identifier))) }
        return .init(members + Array(extensions))
    }

    public func check(audience: String, at now: Int64) throws(IETF.RFC.`7523`.Error) {
        guard self.audience.contains(audience) else { throw .audience(audience) }
        guard now < expiration else { throw .expired }
        if let notBefore, now < notBefore { throw .notYetValid }
    }

    static func audience(_ json: IETF.RFC.`8259`.Object) throws(IETF.RFC.`7523`.Error) -> [String] {
        guard let value = json["aud"] else { throw .missingClaim("aud") }
        if let string = value.string { return [string] }
        guard let array = value.array else {
            throw .invalidClaim("aud", reason: "is neither a string nor an array of strings")
        }
        var audience: [String] = []
        for element in array {
            guard let string = element.string else {
                throw .invalidClaim("aud", reason: "is neither a string nor an array of strings")
            }
            audience.append(string)
        }
        return audience
    }
}
