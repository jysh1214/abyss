int dense_switch(int k, int v)
{
    int v1;
    switch (k) {
    case 0:
        puts("zero");
        v1 = v + 1;
        break;
    case 1:
        puts("one");
        v1 = v << 1;
        break;
    case 2:
        g_counter += v;
        v1 = v - 3;
        break;
    case 3:
        puts("three");
        v1 = v ^ 5;
        break;
    case 4:
        g_counter -= v;
        v1 = v << 2;
        break;
    case 5:
        puts("five");
        v1 = -v;
        break;
    default:
        return 0;
    }
    return v1;
}
