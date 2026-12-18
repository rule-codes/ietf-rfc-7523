public import IETF_RFC
public import IETF_RFC_6749

extension IETF.RFC.`7523` {

    @frozen public enum Grant {}
}

extension IETF.RFC.`7523`.Grant {

    public static let type = IETF.RFC.`3986`.URI(unchecked: "urn:ietf:params:oauth:grant-type:jwt-bearer")
}
