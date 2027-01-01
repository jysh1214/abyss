int logic(int arg0, int arg1, int arg2)
{
    int var_c;
    if (arg0 > 0 && arg1 > 0) {
        var_c = 1;
    } else if (arg0 < -5 || arg2 == 7) {
        var_c = 2;
    } else {
        var_c = 0;
    }
    return var_c;
}
