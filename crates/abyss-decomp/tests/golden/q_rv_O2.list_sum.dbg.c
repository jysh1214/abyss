long list_sum(const struct node *n)
{
    long s;
    if (n == NULL) {
        s = 0;
    } else {
        s = 0;
        do {
            if (n->tag != 0)
                s += n->val;
            n = n->next;
        } while (n != NULL);
    }
    return s;
}
