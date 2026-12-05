class Paths {
    const string Root = @"C:\certs\";
    static System.Security.Cryptography.RSA Make() => System.Security.Cryptography.RSA.Create(1024);
}
