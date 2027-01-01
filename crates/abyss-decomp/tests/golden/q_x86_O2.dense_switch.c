int dense_switch(unsigned int arg0, int arg1)
{
    int v1;
    switch (arg0) {
    case 0:
        puts("zero");
        v1 = arg1 + 1;
        break;
    case 1:
        puts("one");
        v1 = arg1 + arg1;
        break;
    case 2:
        g_counter += arg1;
        v1 = arg1 - 3;
        break;
    case 3:
        puts("three");
        v1 = arg1 ^ 5;
        break;
    case 4:
        g_counter -= arg1;
        v1 = arg1 << 2;
        break;
    case 5:
        puts("five");
        v1 = -arg1;
        break;
    default:
        v1 = 0;
        break;
    }
    return v1;
}
