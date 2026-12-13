val nimbusVersion = "9.40"
val tinkVersion by extra("1.15.0")

plugins {
    alias(libs.plugins.kotlin)
}

dependencies {
    implementation(libs.jose4j)
    implementation(libs.bundles.jetty)
    implementation(libs.bouncycastle.prov.get())
    implementation(platform("io.netty:netty-bom:4.1.118.Final"))
    implementation(libs.netty.handler)
    testImplementation(libs.junit.jupiter)
    implementation("com.nimbusds:nimbus-jose-jwt:$nimbusVersion")
    implementation("com.google.crypto.tink:tink:$tinkVersion")
    implementation("org.example:unknown:$notDefinedAnywhere")
    implementation(libs.not.in.catalog)
    println(libs.versions.jetty.get())
}
