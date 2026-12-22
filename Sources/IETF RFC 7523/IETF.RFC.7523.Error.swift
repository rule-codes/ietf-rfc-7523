public import IETF_RFC
public import IETF_RFC_7519

extension IETF.RFC.`7523` {

    @frozen public enum Error: Swift.Error, Equatable {

        case invalidToken(IETF.RFC.`7519`.JWT.Error)

        case unsigned

        case notAnObject(String)

        case missingClaim(String)

        case invalidClaim(String, reason: String)

        case invalidAlgorithm(String)

        case expired

        case notYetValid

        case audience(String)
    }
}

extension IETF.RFC.`7523`.Error: CustomStringConvertible {
    public var description: String {
        switch self {
        case .invalidToken(let error):
            return "The assertion is not a JWT: \(error)"

        case .unsigned:
            return "The JWT has no signature or MAC"

        case .notAnObject(let part):
            return "The JWT \(part) is not a JSON object"

        case .missingClaim(let name):
            return "The JWT has no '\(name)' claim"

        case .invalidClaim(let name, let reason):
            return "The '\(name)' claim \(reason)"

        case .invalidAlgorithm(let algorithm):
            return "'\(algorithm)' is not a signature or MAC algorithm"

        case .expired:
            return "The JWT has expired"

        case .notYetValid:
            return "The JWT is not valid yet"

        case .audience(let audience):
            return "The JWT does not name '\(audience)' in its audience"
        }
    }
}

extension IETF.RFC.`7523`.Error: Swift.Hashable {}
