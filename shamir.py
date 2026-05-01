import random

def eval_poly(coeffs, x):
    """Ko'phadni hisoblash"""
    result = 0
    for i, c in enumerate(coeffs):
        result += c * (x ** i)
    return result

def split_secret(secret_text, n, k):
    """
    Matnni n ta ulushga bo'lish, kamida k ta ulush kerak
    secret_text: matn (masalan "Assalomu alekum")
    n: ulushlar soni
    k: tiklash uchun kerakli ulushlar soni
    """
    # Matnni butun songa aylantirish (big-endian)
    secret_int = int.from_bytes(secret_text.encode('utf-8'), 'big')
    
    # k-1 darajali ko'phad
    coeffs = [secret_int] + [random.randint(1, 10**12) for _ in range(k-1)]
    
    shares = []
    for i in range(1, n+1):
        x = i
        y = eval_poly(coeffs, x)
        shares.append(str(y))
    
    return shares

def recover_secret(shares, k):
    """
    Ulushlardan matnni tiklash
    shares: ulushlar ro'yxati (matn ko'rinishida)
    k: tiklash uchun ishlatilayotgan ulushlar soni
    """
    try:
        # Ulushlarni raqamga o'tkazish
        shares = shares[:k]
        x_values = list(range(1, len(shares) + 1))
        y_values = [int(s) for s in shares]
        
        # Lagrange interpolyatsiyasi - f(0) ni hisoblash
        secret = 0
        for i in range(k):
            numerator = 1
            denominator = 1
            for j in range(k):
                if j != i:
                    numerator *= (0 - x_values[j])
                    denominator *= (x_values[i] - x_values[j])
            li = numerator // denominator
            secret += y_values[i] * li
        
        # Butun sonni matnga aylantirish (big-endian)
        secret_int = int(secret)
        
        # Baytlarga aylantirish
        if secret_int == 0:
            return ""
        
        # Matnga aylantirish
        byte_length = (secret_int.bit_length() + 7) // 8
        result = secret_int.to_bytes(byte_length, 'big').decode('utf-8')
        return result
        
    except Exception as e:
        print(f"Tiklash xatosi: {e}")
        return None