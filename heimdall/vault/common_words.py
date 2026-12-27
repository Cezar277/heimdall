"""Mots très courants, français et anglais, sans accent (#284).

Une phrase faite uniquement de ces mots se devine mot par mot, quelle que soit
sa longueur. La liste est embarquée : aucun téléchargement, aucune dépendance.
"""

from __future__ import annotations

from typing import Final

COMMON_WORDS: Final[frozenset[str]] = frozenset(
    """
    a ai au aux avec avoir an all and are as at any ans apres avant alors aussi autre avril aout
    be but by big bad bed blue book boy black bird best brother baby back beautiful beach because
    beer before believe birthday boat body bon bonne bonjour bonsoir bonheur beau beaute belle
    bebe beaucoup bien bois bleu blanc blanche blanches boire bras brun brown bateau banane ballon
    bisou bisous bieres biere boulot bureau bus
    car cat can come cool city club computer country crazy champion champions cheese cherry
    chocolate christmas church class coffee company control
    ca ce cet cette ces chat chats chien chiens cheval chevaux chez chaud chemin cher cherie
    cheveux chose ciel cinq cle clef clefs coeur comme comment copain copine corps cote couleur
    cuisine camion campagne canard carte cafe cadeau calin capitaine champagne chanson chance
    chateau chocolat cochon combien code compte crepe
    data database date daughter day dead dear death demo desk dev diamond dinner dog dogs dollar
    don door dragon dream dreams drink drive
    dans de decembre demain depuis dernier des deux dieu dimanche dire dis dix docteur doigt donc
    donnees donner dormir douce doux droit du
    each earth easy eat eight email enter europe ever every everything eye eyes
    eau ecole eglise elle elles en encore enfant enfants ennemi ensemble entre entreprise equipe
    est et etaient etait etais etat ete etoile etre etudiant eux
    face fall family fan fast father favorite feel fire fish five flower fly follow food foot
    football for forever forget four fox free freedom friday friend friends from fun future
    faire fait famille faut femme fenetre fer ferme fete feu fevrier fille fils fin fleur fleurs
    foi fois fond force foret fort fou fraise francais france frere froid fromage fruit
    galaxy game games garden gateau get ginger girl girls give go goal god gold golf good google
    grand grande grass great green guitar gun
    garage garcon gars gens gentil glace gros guerre
    hand happy hard hat hate have he head heart hello help her here hero hey high him his hockey
    holiday home honey hope horse hot hotel hour house how hundred
    hier histoire hiver homme hommes heure heures heureux heureuse huit
    i ice if in internet iron is island it its
    ici idee il ils image
    jack january jesus job jump jumps july june just
    jamais jambe janvier jardin jaune je jeudi jeu jeux jeune joie joli jolie jouer jouet jour
    journee jours joyeux juillet juin jus jusque justice
    key keys kill king kiss kitchen kitty know
    lady last lazy life light like lion little live login long look lost love loves lover lovely
    lucky luck lunch
    la lac laisse lait langue lapin le lent les lettre leur leurs lire lit livre livres loin
    lui lumiere lundi lune lunettes lyon
    machine magic make man manager master matrix may me men metal midnight milk mine mom monday
    money monkey month moon more morning mother mountain mouse movie much music my
    ma madame mai main maintenant mais maison maitre mal maman manger mange marche mardi mari
    mariage mars marseille matin mauvais me mec meilleur meme mer merci mere mes messe midi mieux
    mille moi moins mois mon monde monsieur montagne montre mort mot moto mots mourir mur musique
    name nature need never new news next nice night nine no north not nothing november now number
    ne neige neuf nez ni noel noir noire noires nom non nos notre nous nouveau nouvelle novembre
    nuit nuits
    ocean of off office old on one only open or orange other our out over
    octobre oeil oeuf oiseau olympique on oncle ont ordinateur oreille ou oui ours ouvert
    pain paper paradise party pass passwd peace peanut penguin people pepper perfect phone pink
    pizza place planet play player please police power pretty prince princess private prod
    production project purple put
    page papa papier papillon par paradis parce pareil paresseux parfait paris parler partir pas
    passe passer pays peau peinture pendant penser perdu pere personne petit petite petits peu
    peur peut phrase pied pierre place plage plein pluie plus poche poisson police pomme pommes
    pont porte pour pourquoi premier prendre pres president printemps prison prix professeur
    projet propre puis
    queen question quick quiet
    qu quand quatre que quel quelle qui quoi
    rain rainbow read red remember right river road robot rock rocket root rose run running
    raison rapide reine renard reseau reste reve rever rien rire riviere robe roi rouge route rue
    sad saturday school sea season second secret secure security see server service seven sex she
    shadow ship shoes shop silver simple sing sister six sky sleep small smile smith snow so
    soccer some son song soul soup south space spider spring staging star stars start stop storm
    strong student stupid sugar summer sun sunday sunshine super sweet system
    sa sable sac sage saint saison salle salut samedi sang sans sante saute sauter savoir se
    securite seize sel semaine sept septembre sera serveur ses seul seule si silence singe
    sixieme soeur soir soiree soleil solution sommes sont sorti sortir soupe sourire souris sous
    souvent sport suis super sur surtout systeme
    table take tea teacher team ten test than thank thanks that the their them then there these
    they thing think this thousand three thunder thursday tiger time to today together tomorrow
    too top town train travel tree true trust truth try tuesday turtle two
    ta table tableau tant tante tard tasse te telephone temps terre tes tete theatre tigre toi
    toit tomate ton toujours tour tous tout toute toutes train travail travailler tres triste
    trois trop trouver tu
    under united unicorn universe up us use user
    un une univers
    very victory video voice
    va vache vais vacances vas vault velo vendredi vent ventre verre vers vert verte veux vie
    vieux ville vin vingt violet vite vive vivre voici voila voir voisin voiture vole voler vont
    vos votre vouloir vous voyage vrai vraiment
    walk want war was water way we wednesday week welcome well were west what when where white
    who why wife will win window winner winter with without wolf woman wonderful word words work
    world would wow write
    year years yellow yes yesterday you young your
    zero zebre zoo
    access acces admin administrator base client cloud compagnie local motdepasse network password
    alex alexandre alice amelie amour anna anne antoine arthur aurelie benjamin camille caroline
    catherine celine charles charlie chloe christine christophe claire claude daniel david
    dupont dubois durand elodie emilie emma eric fabien florian francois frederic gabriel
    guillaume hugo isabelle jacques james jean jennifer jeremy jessica john jordan jose joseph
    julie julien kevin laura laurent lea leo louis louise lucas lucie manon marie marine marc
    martin mathieu matthieu maxime michael michel michelle moreau nathalie nicolas nicole olivier
    pascal patrick paul petit philippe pierre quentin raphael richard robert romain sandrine
    sarah sebastien simon sophie stephane stephanie sylvie thierry thomas valerie victor vincent
    william yann adore adorer aimer aime amis ami amie ange animal annee arbre argent
    """.split()
)
