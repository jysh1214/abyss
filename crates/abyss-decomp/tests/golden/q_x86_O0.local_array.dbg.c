int local_array(int n)
{
    int a[8];
    int i;
    for (i = 0; i < 8; i++)
        a[i] = i * n;
    int s = 0;
    for (i = 0; i < 8; i++)
        s += (unsigned char)a[i];
    return s + atoi("12");
}
