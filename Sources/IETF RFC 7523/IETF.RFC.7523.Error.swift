public import IETF_RFC
public import IETF_RFC_7519

extension IETF.RFC.`7523` {

    @frozen public enum Error: Swift.Error, Equatable {

        case invalidToken(IETF.RFC.`7519`.JWT.Error)

        case unsigned

        case claims(IETF.RFC.`7519`.JWT.Claims.Error)

        case invalidAlgorithm(String)
    }
}

extension IETF.RFC.`7523`.Error: CustomStringConvertible {
    public var description: String {
        switch self {
        case .invalidToken(let error):
            return "The assertion is not a JWT: \(error)"

        case .unsigned:
            return "The JWT has no signature or MAC"

        case .claims(let error):
            return "\(error)"

        case .invalidAlgorithm(let algorithm):
            return "'\(algorithm)' is not a signature or MAC algorithm"
        }
    }
}

extension IETF.RFC.`7523`.Error: Swift.Hashable {}
