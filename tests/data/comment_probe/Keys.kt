package demo

val usage = """
    usage: keys /path/to/dir/*
"""

fun keys() = java.security.KeyPairGenerator.getInstance("RSA").apply { initialize(1024) }
fun sig() = java.security.Signature.getInstance("SHA1withRSA")
