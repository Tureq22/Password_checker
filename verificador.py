import re
from zxcvbn import zxcvbn
from datetime import datetime

class VerificadorSenha:
    def __init__(self):
        # Configurações globais
        self.MAX_CHARS = 100
        self.MIN_CHARS_LGPD = 8

    def analisar(self, senha, dados_pessoais=None):
        """
        Realiza a análise completa da senha (Nível 1 e Nível 2).
        :param senha: A string da senha a ser testada.
        :param dados_pessoais: Lista de strings (nome, empresa, time) para verificar se estão na senha.
        """
        
        # 0. Validação de Limite de Entrada (Requisito do Sistema)
        if len(senha) > self.MAX_CHARS:
            return {
                "valido": False,
                "erro_critico": f"A senha excede o limite de {self.MAX_CHARS} caracteres."
            }

        # --- NÍVEL 1: Compliance / Boas Práticas (Regras Rígidas) ---
        # Verifica se atende aos requisitos burocráticos mínimos
        relatorio_compliance = self._verificar_compliance(senha)

        # --- NÍVEL 2: Força Real (Heurística Avançada) ---
        # Usa zxcvbn para verificar entropia, dicionários e padrões
        if dados_pessoais is None:
            dados_pessoais = []
            
        resultado_zxcvbn = zxcvbn(senha, user_inputs=dados_pessoais)
        
        # Montagem do Relatório Final
        relatorio_final = {
            "senha_analisada": "*" * len(senha), # Mascarar no log
            "comprimento": len(senha),
            "compliance_basico": relatorio_compliance, # Passou nas regras mínimas?
            "forca_senha": {
                "score": resultado_zxcvbn['score'], # 0 a 4
                "nivel_texto": self._traduzir_score(resultado_zxcvbn['score']),
                "tempo_estimado_quebra": resultado_zxcvbn['crack_times_display']['offline_slow_hashing_1e4_per_second']
            },
            "feedback": {
                "aviso": resultado_zxcvbn['feedback']['warning'],
                "sugestoes": resultado_zxcvbn['feedback']['suggestions']
            }
        }

        return relatorio_final

    def _verificar_compliance(self, senha):
        """Verifica regras estáticas (Boas Práticas / LGPD Policy)"""
        erros = []
        
        if len(senha) < self.MIN_CHARS_LGPD:
            erros.append("Senha muito curta (mínimo 8 caracteres).")
        
        # Regex para verificar complexidade de caracteres
        if not re.search(r"[A-Z]", senha):
            erros.append("Falta letra maiúscula.")
        if not re.search(r"[a-z]", senha):
            erros.append("Falta letra minúscula.")
        if not re.search(r"[0-9]", senha):
            erros.append("Falta número.")
        if not re.search(r"[!@#$%^&*(),.?\":{}|<>]", senha):
            erros.append("Falta caractere especial.")

        return {
            "aprovado": len(erros) == 0,
            "pendencias": erros
        }

    def _traduzir_score(self, score):
        niveis = ["Muito Fraca (Perigosa)", "Fraca", "Média", "Forte", "Muito Forte"]
        return niveis[score]

# --- ÁREA DE TESTE (SIMULAÇÃO DO USUÁRIO) ---

if __name__ == "__main__":
    verificador = VerificadorSenha()

    print("--- Verificador de Senhas ---")
    
    # Simulação de dados que NÃO devem estar na senha (contexto do usuário)
    # Exemplo: O usuário trabalha na 'Casa Limpa', joga 'War Thunder', time 'Mulas do Sul'
    contexto_usuario = ["Casa Limpa", "Mulas do Sul", "War Thunder", "warthunder", "admin"]
    
    # Input do usuário
    senha_teste = input("Digite a senha para teste (até 100 chars): ")

    resultado = verificador.analisar(senha_teste, dados_pessoais=contexto_usuario)

    # Exibindo Resultado de forma bonita no terminal
    import json
    print("\n--- Relatório de Análise ---")
    print(json.dumps(resultado, indent=4, ensure_ascii=False))