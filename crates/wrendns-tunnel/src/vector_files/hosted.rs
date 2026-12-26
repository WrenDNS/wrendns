// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-926 (spec/14 §4.7, Appendix A; ADR-1180) — the vector file of `hosted-certs-v1`: the two
//! frames in the form of the other files, and PKCS#10 requests judged alone; and that of
//! `hosted-ui-certs-v1` (CLD-930, §4.8): labels and requests. Test data only.
//!
//! An ECDSA signature is random, so the requests were made once and stand here as bytes. Their key
//! is the P-256 scalar of 32 bytes `21`, a secret of nothing; the private half of the RSA key was
//! discarded.

use ring::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use serde_json::{Value, json};
use x509_parser::certification_request::X509CertificationRequest;
use x509_parser::cri_attributes::ParsedCriAttribute;
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::prelude::FromDer as _;

use super::cloud::{frame, row};
use super::{file, with, without};
use crate::vector_judge::{CLUSTER_HEX, NODE_HEX, unhx};

const RID: &str = "0f0e0d0c0b0a09080706050403020100";
const FAULT: &str = "close:protocol_error";
const ADR: &str = "ADR-1180 p2";
/// The DNS site of the README's slug and suffix.
const SITE: &str = "example-dns.wrendns.net";
const RENEW_AT: u64 = 1_805_000_000;

/// The `SubjectPublicKeyInfo` of a P-256 key up to its point: `id-ecPublicKey`, `prime256v1`.
const P256_PREFIX: &str = "3059301306072a8648ce3d020106082a8648ce3d030107034200";
const ECDSA_SHA256: &str = "1.2.840.10045.4.3.2";

/// `(id, description, expect, DER)`.
const CSRS: &[(&str, &str, &str, &str)] = &[
    (
        "csr_good",
        "The two names of the site, and nothing else.",
        "accept",
        "3082010a3081b202010030003059301306072a8648ce3d020106082a8648ce3d03010703420004462dba1ae4fc1a968b4dacf20cdd6dbe1fae34aa971514a63d3405c3d1cfd383b58bbb08c13383428c5853c71c4c851e134b056821e468fe0a977abf4313dde1a050304e06092a864886f70d01090e3141303f303d0603551d110436303482176578616d706c652d646e732e7772656e646e732e6e657482192a2e6578616d706c652d646e732e7772656e646e732e6e6574300a06082a8648ce3d04030203470030440220013a058647af13d0f520f72240762af936969dc983f95b138ace17e12fdab7ab022008b869ee85a4734bb02609581353514e89ae94d3aea808ee89e2f238d0a388df",
    ),
    (
        "csr_wildcard_first",
        "The order of the names means nothing.",
        "accept",
        "3082010a3081b202010030003059301306072a8648ce3d020106082a8648ce3d03010703420004462dba1ae4fc1a968b4dacf20cdd6dbe1fae34aa971514a63d3405c3d1cfd383b58bbb08c13383428c5853c71c4c851e134b056821e468fe0a977abf4313dde1a050304e06092a864886f70d01090e3141303f303d0603551d110436303482192a2e6578616d706c652d646e732e7772656e646e732e6e657482176578616d706c652d646e732e7772656e646e732e6e6574300a06082a8648ce3d040302034700304402202f91a612248d63c2012c30460bc5abd0b11c3eb11f6220ec97e878b36ed9dca702201fe1402f9cec6eff36edc5536663c2c912b5115aa0fda3c176168c81a527660f",
    ),
    (
        "csr_critical_names",
        "The names may be marked critical, since the subject is empty.",
        "accept",
        "3082010d3081b502010030003059301306072a8648ce3d020106082a8648ce3d03010703420004462dba1ae4fc1a968b4dacf20cdd6dbe1fae34aa971514a63d3405c3d1cfd383b58bbb08c13383428c5853c71c4c851e134b056821e468fe0a977abf4313dde1a053305106092a864886f70d01090e3144304230400603551d110101ff0436303482176578616d706c652d646e732e7772656e646e732e6e657482192a2e6578616d706c652d646e732e7772656e646e732e6e6574300a06082a8648ce3d040302034700304402201c87ea5ea17cc5580e222121c3d0d695623d7f88a8e1878087bf7a53df5a1bf102204a25990ab0683283a2622471b305f38a9b94a5ab4d969280092e610275dd51c4",
    ),
    (
        "csr_mixed_case",
        "Host names compare ASCII case-insensitively (section 2.3).",
        "accept",
        "3082010b3081b202010030003059301306072a8648ce3d020106082a8648ce3d03010703420004462dba1ae4fc1a968b4dacf20cdd6dbe1fae34aa971514a63d3405c3d1cfd383b58bbb08c13383428c5853c71c4c851e134b056821e468fe0a977abf4313dde1a050304e06092a864886f70d01090e3141303f303d0603551d110436303482174578616d706c652d444e532e7772656e646e732e6e657482192a2e4558414d504c452d646e732e7772656e646e732e6e6574300a06082a8648ce3d0403020348003045022100dc723b18b0b0064df1a44c715c639dbe36d1801a93a590ec729a8d4d6584f53402201365d6ae41ada4e43b516a4d755d03c6670dacbf0543f6b4e6b30a416ddaa5d8",
    ),
    (
        "csr_signature_fails",
        "One byte changed after signing: no proof that the sender has the key.",
        "csr_refused",
        "3082010a3081b202010030003059301306072a8648ce3d020106082a8648ce3d03010703420004462dba1ae4fc1a968b4dacf20cdd6dbe1fae34aa971514a63d3405c3d1cfd383b58bbb08c13383428c5853c71c4c851e134b056821e468fe0a977abf4313dde1a050304e06092a864886f70d01090e3141303f303d0603551d110436303482176478616d706c652d646e732e7772656e646e732e6e657482192a2e6578616d706c652d646e732e7772656e646e732e6e6574300a06082a8648ce3d04030203470030440220013a058647af13d0f520f72240762af936969dc983f95b138ace17e12fdab7ab022008b869ee85a4734bb02609581353514e89ae94d3aea808ee89e2f238d0a388df",
    ),
    (
        "csr_trailing_byte",
        "A byte after the request.",
        "csr_refused",
        "3082010a3081b202010030003059301306072a8648ce3d020106082a8648ce3d03010703420004462dba1ae4fc1a968b4dacf20cdd6dbe1fae34aa971514a63d3405c3d1cfd383b58bbb08c13383428c5853c71c4c851e134b056821e468fe0a977abf4313dde1a050304e06092a864886f70d01090e3141303f303d0603551d110436303482176578616d706c652d646e732e7772656e646e732e6e657482192a2e6578616d706c652d646e732e7772656e646e732e6e6574300a06082a8648ce3d04030203470030440220013a058647af13d0f520f72240762af936969dc983f95b138ace17e12fdab7ab022008b869ee85a4734bb02609581353514e89ae94d3aea808ee89e2f238d0a388df00",
    ),
    (
        "csr_p384_key",
        "A P-384 key.",
        "csr_refused",
        "308201483081cf02010030003076301006072a8648ce3d020106052b8104002203620004fea997ada9781a8bbd3dbee480c215c9ce0fb6dbd7e7523cf8db4714899b77aae82d42e725ec29a5caab005a769d02fb31679987b40d82385440e665263256998ee15a2c0f7b0683d0da8e9a1d22022268305d627ef6067e35db99485454ba45a050304e06092a864886f70d01090e3141303f303d0603551d110436303482176578616d706c652d646e732e7772656e646e732e6e657482192a2e6578616d706c652d646e732e7772656e646e732e6e6574300a06082a8648ce3d0403020368003065023100b5d8acca207157f4238a0995254c9287f47ec2061220191c92f1d7400e915e30b8955a656af13f6e2b42e5cc34fac99b023064ad4a664abaf6342c89b6c1222c25eaaa6e7ce6ad60c232dc7a99f13ca1d6fef9a718aee991f8eb2767f1f7122f360b",
    ),
    (
        "csr_rsa_key",
        "An RSA key.",
        "csr_refused",
        "308202953082017d020100300030820122300d06092a864886f70d01010105000382010f003082010a0282010100d32bc61468bb871f53d8843d946ae7199e5bacf90ed4107c911add87585b05aa7726a31e21911478d6d9b02335f6fd854f42e3dad0c1a3654da0cbfaf3d543665dba8ea364ebb9edde64ff3df385889dff24c8232067ab122649cc4c3cbe521a9ea8a55475375972b30665de37aa8e4ffef3d18e02583591f357fc71d16b579e2161d441bb36d514b105f220de644954717e5760472eb130d5f71ec41b3900edb86bb05ebce7bf02c67cb765dd53cf3e6e3e2c3cc88765bcd9d1391d8d7b5af48361c9e6397284f80e80143d83b3e3a0f0b3d7ecbf0552a661d49bfbbdcdb3db6bd34d9532f90806adc75055d70db033aa544765683762f3270f9cedb7f284810203010001a050304e06092a864886f70d01090e3141303f303d0603551d110436303482176578616d706c652d646e732e7772656e646e732e6e657482192a2e6578616d706c652d646e732e7772656e646e732e6e6574300d06092a864886f70d01010b05000382010100035858649509dcae65ed22537e3bd4a9b3234c722d0df7122f9c769fdda25de4d9e25cabe3ba056d54e87164c80b9d7da7d1146f7c489d53726282b315b45ccc4dc26712d430636e0efaf4210bd14a44bf8a5347d3536819f832cecb5f9454b007518125806a64b8efa607593cf0956edb8ecb8d226d89d61b7cd289c11a54367c9f9da65e527a3cb2cbd47c9e0efc8ab23a2edbb78a358aef9d04a89fc411155aaaf02472d6782ba1dfa9704519369e5068d87c531dcfd4bb5fb94ec0e3ce1215a4b54647ce957e9ee8039cbe67954e7181a16e92582b9acb9886c467d556040e0387e2173e83180fcb6553254e4b7cbe0dbbab60cb1c0efdf348e91552aade",
    ),
    (
        "csr_ed25519_key",
        "An Ed25519 key, which phones do not take.",
        "csr_refused",
        "3081d03081830201003000302a300506032b6570032100884b8857f4eaa1613c61504db34d4beaf346517a0e31de3cddd4d9b4201d9d0ba050304e06092a864886f70d01090e3141303f303d0603551d110436303482176578616d706c652d646e732e7772656e646e732e6e657482192a2e6578616d706c652d646e732e7772656e646e732e6e6574300506032b6570034100485e0954cb6640e17c9f508aff1c90794fd09d0b0c256c1a85e4e14dcee6fbe77aca9da432cc428b68e920714946f90ee0a76387d2fcb495b2adc837b65c020b",
    ),
    (
        "csr_sha384",
        "A P-256 key, but signed with ECDSA and SHA-384.",
        "csr_refused",
        "3082010c3081b202010030003059301306072a8648ce3d020106082a8648ce3d03010703420004462dba1ae4fc1a968b4dacf20cdd6dbe1fae34aa971514a63d3405c3d1cfd383b58bbb08c13383428c5853c71c4c851e134b056821e468fe0a977abf4313dde1a050304e06092a864886f70d01090e3141303f303d0603551d110436303482176578616d706c652d646e732e7772656e646e732e6e657482192a2e6578616d706c652d646e732e7772656e646e732e6e6574300a06082a8648ce3d0403030349003046022100fa58647f8423b01b7954a8f1c1b6942fd3240773174f5de7895c6109bf770296022100ee2399a0fcb2054bdf0a0577b2738ac22b94bfc802d34b936b7ff11a93366752",
    ),
    (
        "csr_with_subject",
        "A subject that is not empty.",
        "csr_refused",
        "3082012d3081d402010030223120301e06035504030c176578616d706c652d646e732e7772656e646e732e6e65743059301306072a8648ce3d020106082a8648ce3d03010703420004462dba1ae4fc1a968b4dacf20cdd6dbe1fae34aa971514a63d3405c3d1cfd383b58bbb08c13383428c5853c71c4c851e134b056821e468fe0a977abf4313dde1a050304e06092a864886f70d01090e3141303f303d0603551d110436303482176578616d706c652d646e732e7772656e646e732e6e657482192a2e6578616d706c652d646e732e7772656e646e732e6e6574300a06082a8648ce3d040302034800304502210098902d394727253e94fd870a107d1371aea5409782329939fd7ee16e819363000220356b633389d1414b46705c2b60fc80f0e5252772bc64d050ae0247e3a719194b",
    ),
    (
        "csr_other_extension",
        "It asks for another extension beside the names.",
        "csr_refused",
        "308201193081c002010030003059301306072a8648ce3d020106082a8648ce3d03010703420004462dba1ae4fc1a968b4dacf20cdd6dbe1fae34aa971514a63d3405c3d1cfd383b58bbb08c13383428c5853c71c4c851e134b056821e468fe0a977abf4313dde1a05e305c06092a864886f70d01090e314f304d303d0603551d110436303482176578616d706c652d646e732e7772656e646e732e6e657482192a2e6578616d706c652d646e732e7772656e646e732e6e6574300c0603551d13040530030101ff300a06082a8648ce3d0403020348003045022073278d390dbe2145d78ecb537626e6fd52fa7b20a821eb075ad3daa2f561fa3a022100d3d69e7f051b90f1d272281f964dc692e3807befc2ccdb4af4528f748454f347",
    ),
    (
        "csr_other_attribute",
        "Another attribute beside the extension request.",
        "csr_refused",
        "3082011e3081c402010030003059301306072a8648ce3d020106082a8648ce3d03010703420004462dba1ae4fc1a968b4dacf20cdd6dbe1fae34aa971514a63d3405c3d1cfd383b58bbb08c13383428c5853c71c4c851e134b056821e468fe0a977abf4313dde1a062301006092a864886f70d01090731030c0178304e06092a864886f70d01090e3141303f303d0603551d110436303482176578616d706c652d646e732e7772656e646e732e6e657482192a2e6578616d706c652d646e732e7772656e646e732e6e6574300a06082a8648ce3d0403020349003046022100a4f628bb107738e813d6c34d1daa09d3d41ace4cb5e99ec308234155f00e1c3f022100f5bf562b632866a7b70bcb4e495a67e68acbcfaceea09ad7edd6e53190eaa430",
    ),
    (
        "csr_without_names",
        "It asks for no name at all.",
        "csr_refused",
        "3081bb306202010030003059301306072a8648ce3d020106082a8648ce3d03010703420004462dba1ae4fc1a968b4dacf20cdd6dbe1fae34aa971514a63d3405c3d1cfd383b58bbb08c13383428c5853c71c4c851e134b056821e468fe0a977abf4313dde1a000300a06082a8648ce3d0403020349003046022100d4d8ee5c7067caedeadf99a274203511c83e181e50371ecba148735a11862e6e022100d2137c06c73910a4e4349431d3e3f811e8e0b6ae0e711cad1e6c35b084f3c1d4",
    ),
    (
        "csr_site_only",
        "Only the site, not the names below it.",
        "cert_names_refused",
        "3081f130819702010030003059301306072a8648ce3d020106082a8648ce3d03010703420004462dba1ae4fc1a968b4dacf20cdd6dbe1fae34aa971514a63d3405c3d1cfd383b58bbb08c13383428c5853c71c4c851e134b056821e468fe0a977abf4313dde1a035303306092a864886f70d01090e3126302430220603551d11041b301982176578616d706c652d646e732e7772656e646e732e6e6574300a06082a8648ce3d0403020349003046022100851312d4e98720e7219249136601b59359a285d9669671d9ed650709db212d9e022100c1a8474e035b959bf76f74bfa57b139c1796067ddd84d97edb26bcdc94451c30",
    ),
    (
        "csr_wildcard_only",
        "Only the names below the site.",
        "cert_names_refused",
        "3081f230819902010030003059301306072a8648ce3d020106082a8648ce3d03010703420004462dba1ae4fc1a968b4dacf20cdd6dbe1fae34aa971514a63d3405c3d1cfd383b58bbb08c13383428c5853c71c4c851e134b056821e468fe0a977abf4313dde1a037303506092a864886f70d01090e3128302630240603551d11041d301b82192a2e6578616d706c652d646e732e7772656e646e732e6e6574300a06082a8648ce3d04030203480030450220433822c322391acd99306f89af0dbb81ee973e86c41484d9c09c4f76b655a411022100d561fd393d99106f9852560987aba1a2586b326a68d62afc72eb40253daba00e",
    ),
    (
        "csr_third_name",
        "A UI name beside the two.",
        "cert_names_refused",
        "308201203081c702010030003059301306072a8648ce3d020106082a8648ce3d03010703420004462dba1ae4fc1a968b4dacf20cdd6dbe1fae34aa971514a63d3405c3d1cfd383b58bbb08c13383428c5853c71c4c851e134b056821e468fe0a977abf4313dde1a065306306092a864886f70d01090e3156305430520603551d11044b304982176578616d706c652d646e732e7772656e646e732e6e657482192a2e6578616d706c652d646e732e7772656e646e732e6e657482136578616d706c652e7772656e646e732e6e6574300a06082a8648ce3d040302034800304502203899ce63c296f024aad50cac0215b9e84ff2509f8e52604880e7d219d40f399e022100b1408dacac730b0400516f8c3d321900fdd315f2d9b14606ad0ac3b20cfa8545",
    ),
    (
        "csr_ui_names",
        "The UI name and the names below it.",
        "cert_names_refused",
        "308201023081aa02010030003059301306072a8648ce3d020106082a8648ce3d03010703420004462dba1ae4fc1a968b4dacf20cdd6dbe1fae34aa971514a63d3405c3d1cfd383b58bbb08c13383428c5853c71c4c851e134b056821e468fe0a977abf4313dde1a048304606092a864886f70d01090e3139303730350603551d11042e302c82136578616d706c652e7772656e646e732e6e657482152a2e6578616d706c652e7772656e646e732e6e6574300a06082a8648ce3d040302034700304402206103f1d209c27e8244f13222a17b503ba1ee204f96766e386e627460f5a7fe860220508bec65f19caa0be3c658016780ab251f2abef7115bffd7704a1eddf47e205c",
    ),
    (
        "csr_other_tenant",
        "Another tenant's DNS site.",
        "cert_names_refused",
        "3082010b3081b202010030003059301306072a8648ce3d020106082a8648ce3d03010703420004462dba1ae4fc1a968b4dacf20cdd6dbe1fae34aa971514a63d3405c3d1cfd383b58bbb08c13383428c5853c71c4c851e134b056821e468fe0a977abf4313dde1a050304e06092a864886f70d01090e3141303f303d0603551d11043630348217616e6f746865722d646e732e7772656e646e732e6e657482192a2e616e6f746865722d646e732e7772656e646e732e6e6574300a06082a8648ce3d04030203480030450221008f6a79cfff537f44583f522092d506ed6c8ca77cb777744e5275b9ce062a48700220165052222d083f7d2ad2fb79a98e4e7e3c19d257b935f0cfb6b987494ab84c50",
    ),
    (
        "csr_name_twice",
        "A name twice.",
        "cert_names_refused",
        "308201263081cd02010030003059301306072a8648ce3d020106082a8648ce3d03010703420004462dba1ae4fc1a968b4dacf20cdd6dbe1fae34aa971514a63d3405c3d1cfd383b58bbb08c13383428c5853c71c4c851e134b056821e468fe0a977abf4313dde1a06b306906092a864886f70d01090e315c305a30580603551d110451304f82176578616d706c652d646e732e7772656e646e732e6e657482192a2e6578616d706c652d646e732e7772656e646e732e6e657482192a2e6578616d706c652d646e732e7772656e646e732e6e6574300a06082a8648ce3d040302034800304502207e5532571043aab9f78a7eca4ccd5322baf7cc31e7168ce57664cc89ef11042d022100a3a12df495bdd2cdf927315988e84ef405e53d2ee16314f61d8024da0402f7da",
    ),
    (
        "csr_deeper_wildcard",
        "A wildcard two labels below the site.",
        "cert_names_refused",
        "3082010c3081b402010030003059301306072a8648ce3d020106082a8648ce3d03010703420004462dba1ae4fc1a968b4dacf20cdd6dbe1fae34aa971514a63d3405c3d1cfd383b58bbb08c13383428c5853c71c4c851e134b056821e468fe0a977abf4313dde1a052305006092a864886f70d01090e31433041303f0603551d110438303682176578616d706c652d646e732e7772656e646e732e6e6574821b2a2e612e6578616d706c652d646e732e7772656e646e732e6e6574300a06082a8648ce3d0403020347003044022010818e09d2ead602c182f1e8c831b10e1ae2f15b2f50cbb1f5a052a920c9d6ed02203f61f27d88976625fa71bf035a723b7435fc83876831a2320c86dc161b54538c",
    ),
    (
        "csr_address",
        "An IP address beside the two.",
        "cert_names_refused",
        "308201103081b802010030003059301306072a8648ce3d020106082a8648ce3d03010703420004462dba1ae4fc1a968b4dacf20cdd6dbe1fae34aa971514a63d3405c3d1cfd383b58bbb08c13383428c5853c71c4c851e134b056821e468fe0a977abf4313dde1a056305406092a864886f70d01090e3147304530430603551d11043c303a82176578616d706c652d646e732e7772656e646e732e6e657482192a2e6578616d706c652d646e732e7772656e646e732e6e65748704cb007109300a06082a8648ce3d04030203470030440220016e87d6c4359e38e9b4f566882324f67a1ceb50d140896f2e048d538d6d317502205e4bfd2355a35bd2f10475863a55a931d21321e2dccdc4041530a297883f2a81",
    ),
    (
        "csr_trailing_dot",
        "Names with a final dot.",
        "cert_names_refused",
        "3082010c3081b402010030003059301306072a8648ce3d020106082a8648ce3d03010703420004462dba1ae4fc1a968b4dacf20cdd6dbe1fae34aa971514a63d3405c3d1cfd383b58bbb08c13383428c5853c71c4c851e134b056821e468fe0a977abf4313dde1a052305006092a864886f70d01090e31433041303f0603551d110438303682186578616d706c652d646e732e7772656e646e732e6e65742e821a2a2e6578616d706c652d646e732e7772656e646e732e6e65742e300a06082a8648ce3d04030203470030440220724998648c8d107b511817cc8122216706bdbb6a6b307e2f0bc9b37b24a1e8c90220219da700602a2a9933dd8ca03caa828ca432a4d877a430d060b78e1da55d8c54",
    ),
];

/// REQ: CLD-930 (§4.8) — requests judged for the web UI's names of the README's cluster and node, with
/// the same key; made once too.
const UI_CSRS: &[(&str, &str, &str, &str)] = &[
    (
        "csr_good",
        "The two names, and nothing else.",
        "accept",
        "3082010f3081b602010030003059301306072a8648ce3d020106082a8648ce3d03010703420004462dba1ae4fc1a968b4dacf20cdd6dbe1fae34aa971514a63d3405c3d1cfd383b58bbb08c13383428c5853c71c4c851e134b056821e468fe0a977abf4313dde1a054305206092a864886f70d01090e3145304330410603551d110101ff0437303582136578616d706c652e7772656e646e732e6e6574821e6e2d796c34796c687a362e6578616d706c652e7772656e646e732e6e6574300a06082a8648ce3d04030203480030450220114bfb9be1e4fff0e15020b97903c55f3f51e1b0fc72d78fcf817f80284e63e3022100bca3a9d6387e1431fb4cf63e7cb2ffce1f79d21d9936529ad518be701c1af378",
    ),
    (
        "csr_other_order",
        "The same two names, the other one first.",
        "accept",
        "3082010e3081b602010030003059301306072a8648ce3d020106082a8648ce3d03010703420004462dba1ae4fc1a968b4dacf20cdd6dbe1fae34aa971514a63d3405c3d1cfd383b58bbb08c13383428c5853c71c4c851e134b056821e468fe0a977abf4313dde1a054305206092a864886f70d01090e3145304330410603551d110101ff04373035821e6e2d796c34796c687a362e6578616d706c652e7772656e646e732e6e657482136578616d706c652e7772656e646e732e6e6574300a06082a8648ce3d040302034700304402205c9a1e2ff0158cdecc192b9d422d410d0f115a77384be8b6d937b6b6e2e39d6702201c549ee647689317d4ba3ea16f2dc7240435849f23b9417b9275e7a861519dad",
    ),
    (
        "csr_slug_only",
        "Only the name of the whole site.",
        "cert_names_refused",
        "3081ef30819602010030003059301306072a8648ce3d020106082a8648ce3d03010703420004462dba1ae4fc1a968b4dacf20cdd6dbe1fae34aa971514a63d3405c3d1cfd383b58bbb08c13383428c5853c71c4c851e134b056821e468fe0a977abf4313dde1a034303206092a864886f70d01090e3125302330210603551d110101ff0417301582136578616d706c652e7772656e646e732e6e6574300a06082a8648ce3d040302034800304502210086401b85340cc87c7169e0bf8092b0fad5797ac879ea83202cce037e2027922102204538922a5ec3f302d5afea4174383882e1655afeed31f19eecb80b9912caf7c9",
    ),
    (
        "csr_label_only",
        "Only the node's own label.",
        "cert_names_refused",
        "3081fb3081a102010030003059301306072a8648ce3d020106082a8648ce3d03010703420004462dba1ae4fc1a968b4dacf20cdd6dbe1fae34aa971514a63d3405c3d1cfd383b58bbb08c13383428c5853c71c4c851e134b056821e468fe0a977abf4313dde1a03f303d06092a864886f70d01090e3130302e302c0603551d110101ff04223020821e6e2d796c34796c687a362e6578616d706c652e7772656e646e732e6e6574300a06082a8648ce3d0403020349003046022100a06b13d1a792d3fc8b8434d3580d414f8e836cf0b7ac95a7a103190d5d615441022100ec75e0a2e4609b28d40bcfc9908e8463996772a689d4baf6dfb96f5424d92848",
    ),
    (
        "csr_node_name",
        "The node's configured name in place of its label: a certificate would make it public for good.",
        "cert_names_refused",
        "3082010a3081b102010030003059301306072a8648ce3d020106082a8648ce3d03010703420004462dba1ae4fc1a968b4dacf20cdd6dbe1fae34aa971514a63d3405c3d1cfd383b58bbb08c13383428c5853c71c4c851e134b056821e468fe0a977abf4313dde1a04f304d06092a864886f70d01090e3140303e303c0603551d110101ff0432303082136578616d706c652e7772656e646e732e6e6574821970692d30312e6578616d706c652e7772656e646e732e6e6574300a06082a8648ce3d0403020348003045022100f571022b4892df904498804639dd5cae6978cd443f99f4667f43e4c09a59b3a20220495a6edc70dae94f2d7c887b3d11e083d8d79e14ecb011edd8e427f6a95bfea6",
    ),
    (
        "csr_other_label",
        "Another node's label.",
        "cert_names_refused",
        "3082010e3081b602010030003059301306072a8648ce3d020106082a8648ce3d03010703420004462dba1ae4fc1a968b4dacf20cdd6dbe1fae34aa971514a63d3405c3d1cfd383b58bbb08c13383428c5853c71c4c851e134b056821e468fe0a977abf4313dde1a054305206092a864886f70d01090e3145304330410603551d110101ff0437303582136578616d706c652e7772656e646e732e6e6574821e6e2d7475626a6f7878762e6578616d706c652e7772656e646e732e6e6574300a06082a8648ce3d0403020347003044022070c519edca68276a7499ac8abdc4f68ccf58f9aa1570ecbd2259a2da174b78b4022019384d5f61b82388fb618f7a296c0161c4e15aee5526b86b6e49c1c39186a08d",
    ),
    (
        "csr_wildcard",
        "The names below the UI name: the authority refuses a wildcard beside a name that it covers.",
        "cert_names_refused",
        "308201063081ad02010030003059301306072a8648ce3d020106082a8648ce3d03010703420004462dba1ae4fc1a968b4dacf20cdd6dbe1fae34aa971514a63d3405c3d1cfd383b58bbb08c13383428c5853c71c4c851e134b056821e468fe0a977abf4313dde1a04b304906092a864886f70d01090e313c303a30380603551d110101ff042e302c82136578616d706c652e7772656e646e732e6e657482152a2e6578616d706c652e7772656e646e732e6e6574300a06082a8648ce3d0403020348003045022041b87e8a8267be2a7905a636a5e6ef28afa3f5c6b9ded9f8a3f4de1daa01c74e022100bfd20161f7fb5f796e14ffbe2803af03eb7afa102e6603945a9985977cf630e0",
    ),
    (
        "csr_third_name",
        "The DNS site beside the two.",
        "cert_names_refused",
        "308201293081cf02010030003059301306072a8648ce3d020106082a8648ce3d03010703420004462dba1ae4fc1a968b4dacf20cdd6dbe1fae34aa971514a63d3405c3d1cfd383b58bbb08c13383428c5853c71c4c851e134b056821e468fe0a977abf4313dde1a06d306b06092a864886f70d01090e315e305c305a0603551d110101ff0450304e82136578616d706c652e7772656e646e732e6e6574821e6e2d796c34796c687a362e6578616d706c652e7772656e646e732e6e657482176578616d706c652d646e732e7772656e646e732e6e6574300a06082a8648ce3d0403020349003046022100cb010d558ddd6e3fdf8ff7250381ed296ce7e6415952aa45aa379ea4841edebe022100ea98597a87082f417615f6b9390d7f150c57a23e1b507210e73bf6d7a21fb7e3",
    ),
    (
        "csr_dns_site",
        "The DNS site's names, judged as a request for the UI's: which certificate it is for is said by its names (section 4.7).",
        "cert_names_refused",
        "3082010e3081b502010030003059301306072a8648ce3d020106082a8648ce3d03010703420004462dba1ae4fc1a968b4dacf20cdd6dbe1fae34aa971514a63d3405c3d1cfd383b58bbb08c13383428c5853c71c4c851e134b056821e468fe0a977abf4313dde1a053305106092a864886f70d01090e3144304230400603551d110101ff0436303482176578616d706c652d646e732e7772656e646e732e6e657482192a2e6578616d706c652d646e732e7772656e646e732e6e6574300a06082a8648ce3d0403020348003045022100c42c20bd449325e16c204f0809143414d20075e1d77cac208a44a0b50ceb3e74022075d8a38b2cc11a27ea6646c6fc6f5b7457067c1305b0fa668c140905ca7a0b22",
    ),
    (
        "csr_other_tenant",
        "Another tenant's slug, with this node's label.",
        "cert_names_refused",
        "3082010d3081b402010030003059301306072a8648ce3d020106082a8648ce3d03010703420004462dba1ae4fc1a968b4dacf20cdd6dbe1fae34aa971514a63d3405c3d1cfd383b58bbb08c13383428c5853c71c4c851e134b056821e468fe0a977abf4313dde1a052305006092a864886f70d01090e31433041303f0603551d110101ff0435303382127365636f6e642e7772656e646e732e6e6574821d6e2d796c34796c687a362e7365636f6e642e7772656e646e732e6e6574300a06082a8648ce3d0403020348003045022028cc0fc934441f16647c39d002eec726d5b528ef449475e2458955694777a581022100b602a956e5e77cc40c19dc95b1cd36824febce80bc7e3363c38f2121f1e1de97",
    ),
];

/// The judgement of a request for exactly `names` (§4.7, §4.8): its form and its signature first, then the
/// names.
fn csr_verdict(der: &[u8], mut names: Vec<String>) -> Result<(), &'static str> {
    const REFUSED: &str = "csr_refused";
    let Ok(([], csr)) = X509CertificationRequest::from_der(der) else {
        return Err(REFUSED);
    };
    let info = &csr.certification_request_info;
    let spki = info.subject_pki.raw;
    let point = spki.strip_prefix(unhx(P256_PREFIX).as_slice());
    let point = point
        .filter(|p| p.len() == 65 && p[0] == 4)
        .ok_or(REFUSED)?;
    if info.version.0 != 0
        || info.subject.iter_rdn().next().is_some()
        || csr.signature_algorithm.algorithm.to_id_string() != ECDSA_SHA256
        || UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point)
            .verify(info.raw, &csr.signature_value.data)
            .is_err()
    {
        return Err(REFUSED);
    }
    let [attribute] = info.attributes() else {
        return Err(REFUSED);
    };
    let ParsedCriAttribute::ExtensionRequest(asked) = attribute.parsed_attribute() else {
        return Err(REFUSED);
    };
    let [extension] = asked.extensions.as_slice() else {
        return Err(REFUSED);
    };
    let ParsedExtension::SubjectAlternativeName(san) = extension.parsed_extension() else {
        return Err(REFUSED);
    };
    let mut asked: Vec<String> = Vec::new();
    for n in &san.general_names {
        match n {
            GeneralName::DNSName(n) => asked.push(n.to_ascii_lowercase()),
            _ => return Err("cert_names_refused"),
        }
    }
    asked.sort_unstable();
    names.sort_unstable();
    if asked == names {
        Ok(())
    } else {
        Err("cert_names_refused")
    }
}

/// The outcome for a vector whose `object` is `CertRequestCsr`.
pub(crate) fn judge_csr(v: &Value) -> &'static str {
    let text = |v: &Value| v.as_str().expect("text").to_owned();
    // The names themselves (§4.8), or the DNS site and those below it (§4.7).
    let names = v["names"].as_array().map_or_else(
        || {
            let site = text(&v["site"]);
            vec![format!("*.{site}"), site]
        },
        |n| n.iter().map(text).collect(),
    );
    csr_verdict(&unhx(&text(&v["csr_hex"])), names)
        .err()
        .unwrap_or("accept")
}

fn hosted_file() -> Value {
    let f = "hosted_cert";
    let req = json!({"request_id": RID, "csr": CSRS[0].3});
    let mut v = frame(
        f,
        ADR,
        "CertRequest",
        "cert_request",
        "up",
        req.clone(),
        vec![
            row(
                "csr_empty",
                "csr is at least one byte.",
                without(req.clone(), "csr"),
                FAULT,
            ),
            row(
                "csr_4096_bytes",
                "csr is at most 4 KiB; what is in it is judged by the answer's status.",
                with(req.clone(), "csr", json!("30".repeat(4096))),
                "accept",
            ),
            row(
                "csr_4097_bytes",
                "csr is at most 4 KiB.",
                with(req, "csr", json!("30".repeat(4097))),
                FAULT,
            ),
        ],
    );
    let two = json!(["3003020100", "3003020101"]);
    let issued = json!({"request_id": RID, "certificate_chain": two, "status": "cert_issued", "renew_at": RENEW_AT});
    let wait =
        |status: &str, s: u32| json!({"request_id": RID, "status": status, "retry_after_s": s});
    let chain_of = |n: usize| json!(vec!["3003020100"; n]);
    let mut more = vec![
        row(
            "renew_at_unknown",
            "The cloud does not know when to renew: the node goes by the certificate's life.",
            without(issued.clone(), "renew_at"),
            "accept",
        ),
        row(
            "chain_of_six",
            "At most six certificates.",
            with(issued.clone(), "certificate_chain", chain_of(6)),
            "accept",
        ),
        row(
            "chain_of_seven",
            "At most six certificates.",
            with(issued.clone(), "certificate_chain", chain_of(7)),
            FAULT,
        ),
        row(
            "chain_of_one",
            "A certificate comes with at least one issuer.",
            with(issued.clone(), "certificate_chain", chain_of(1)),
            FAULT,
        ),
        row(
            "certificate_empty",
            "Each certificate is at least one byte.",
            with(
                issued.clone(),
                "certificate_chain",
                json!(["3003020100", ""]),
            ),
            FAULT,
        ),
        row(
            "certificate_over_16_kib",
            "Each certificate is at most 16 KiB.",
            with(
                issued.clone(),
                "certificate_chain",
                json!(["3003020100", "30".repeat(16 * 1024 + 1)]),
            ),
            FAULT,
        ),
        row(
            "issued_without_chain",
            "cert_issued needs a chain.",
            without(issued.clone(), "certificate_chain"),
            FAULT,
        ),
        row(
            "status_empty",
            "status is a code.",
            without(issued.clone(), "status"),
            FAULT,
        ),
        row(
            "status_not_a_code",
            "status is a code.",
            with(wait("issuance_pending", 30), "status", json!("Pending!")),
            FAULT,
        ),
        row(
            "pending_with_chain",
            "Only cert_issued has a chain.",
            with(issued.clone(), "status", json!("issuance_pending")),
            FAULT,
        ),
        row(
            "pending_with_renew_at",
            "Only cert_issued has renew_at.",
            with(wait("issuance_pending", 30), "renew_at", json!(RENEW_AT)),
            FAULT,
        ),
        row(
            "retry_after_7_days",
            "The longest wait.",
            wait("issuance_limited", 604_800),
            "accept",
        ),
        row(
            "retry_after_over_7_days",
            "A wait is at most 7 days.",
            wait("issuance_limited", 604_801),
            FAULT,
        ),
        row(
            "status_unknown",
            "An unknown code is shown and never acted on.",
            wait("from_a_later_cloud", 0),
            "accept",
        ),
    ];
    for (id, status, s) in [
        ("issuance_pending", "issuance_pending", 30),
        ("issuance_failed", "issuance_failed", 21_600),
        ("csr_refused", "csr_refused", 0),
        ("cert_names_refused", "cert_names_refused", 0),
        ("node_not_confirmed", "node_not_confirmed", 0),
        ("store_unavailable", "store_unavailable", 0),
    ] {
        more.push(row(
            id,
            "An answer without a certificate.",
            wait(status, s),
            "accept",
        ));
    }
    v.extend(frame(
        f,
        ADR,
        "CertChain",
        "cert_chain",
        "down",
        issued,
        more,
    ));
    for (id, description, expect, der) in CSRS {
        let one = json!({
            "id": format!("{f}/{id}"),
            "spec": "4.7",
            "adr": ADR,
            "direction": "up",
            "frame": "(object)",
            "object": "CertRequestCsr",
            "description": description,
            "site": SITE,
            "csr_hex": der,
            "expect": expect,
        });
        assert_eq!(judge_csr(&one), *expect, "{id}");
        v.push(one);
    }
    file(
        "CertRequest, CertChain",
        "The frames of the feature group hosted-certs-v1 (tags 32 and 33, section 4.7), and PKCS#10 requests judged alone for the site in the key site.",
        v,
    )
}

/// The label for a vector whose `object` is `NodeLabel`.
pub(crate) fn judge_label(v: &Value) -> String {
    let id = |k: &str| -> [u8; 8] {
        let id = unhx(v[k].as_str().expect("text"));
        id.try_into().expect("8 bytes")
    };
    crate::hosted::node_label(&id("cluster_id"), &id("node_id"))
}

/// REQ: CLD-930 (§4.8; ADR-1185 points 1 and 2).
fn hosted_ui_file() -> Value {
    const ADR: &str = "ADR-1185 p2";
    let f = "hosted_ui";
    let one = |id: &str, object: &str, description: &str, expect: &str| {
        json!({
            "id": format!("{f}/{id}"),
            "spec": "4.8",
            "adr": ADR,
            "direction": "up",
            "frame": "(object)",
            "object": object,
            "description": description,
            "expect": expect,
        })
    };
    let mut v = Vec::new();
    for (id, description, cluster, node, label) in [
        (
            "label",
            "The label of the README's node.",
            CLUSTER_HEX,
            NODE_HEX,
            "n-yl4ylhz6",
        ),
        (
            "label_other_node",
            "Another node of the same cluster.",
            CLUSTER_HEX,
            "0909090909090909",
            "n-tubjoxxv",
        ),
        (
            "label_ids_swapped",
            "The cluster's ID comes first.",
            NODE_HEX,
            CLUSTER_HEX,
            "n-kbr6zrt6",
        ),
        (
            "label_zeros",
            "Each ID is always its 8 bytes.",
            "0000000000000000",
            "0000000000000000",
            "n-d2axhy27",
        ),
    ] {
        let o = with(
            one(id, "NodeLabel", description, label),
            "cluster_id",
            json!(cluster),
        );
        let o = with(o, "node_id", json!(node));
        assert_eq!(judge_label(&o), label, "{id}");
        v.push(o);
    }
    let site = SITE.replace("-dns", "");
    let names = json!([site, format!("n-yl4ylhz6.{site}")]);
    for (id, description, expect, der) in UI_CSRS {
        let o = with(
            one(id, "CertRequestCsr", description, expect),
            "names",
            names.clone(),
        );
        let o = with(o, "csr_hex", json!(der));
        assert_eq!(judge_csr(&o), *expect, "{id}");
        v.push(o);
    }
    file(
        "CertRequest",
        "The feature group hosted-ui-certs-v1 (section 4.8): the neutral label of a node, and PKCS#10 requests judged alone for the two names in the key names. The frames are those of hosted_cert.json.",
        v,
    )
}

pub(super) fn files() -> Vec<(&'static str, Value)> {
    vec![
        ("hosted_cert.json", hosted_file()),
        ("hosted_ui.json", hosted_ui_file()),
    ]
}
