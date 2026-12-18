public import IETF_RFC
public import IETF_RFC_6749

extension IETF.RFC.`7523` {

    @frozen public enum Client {}
}

extension IETF.RFC.`7523`.Client {

    public static let type = IETF.RFC.`3986`.URI(
        unchecked: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
    )
}
